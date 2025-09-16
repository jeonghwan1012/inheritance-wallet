//SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Inheritance 2-of-3 Wallet (스켈레톤)
 * - ALIVE: 2-of-3 이며 반드시 owner(피상속인) 승인 포함
 * - PENDING_DEATH: 사망 신고 후 이의기간(실행 중단 권장)
 * - DECEASED: owner 제외 2-of-3 (기본), 옵션: heir 단독 + 타임락
 *
 * ⚠️ 실서비스 전 필수: 보안감사, EIP-712 증빙검증, 업그레이드(Proxy), 이벤트/에러 보강, 재진입/권한 설계
 */
contract InheritanceWallet {
    // -------- 기본 설정 --------
    enum LifeState { ALIVE, PENDING_DEATH, DECEASED }
    LifeState public state;

    address public owner;      // 피상속인
    address public heir;       // 상속자
    address public custodian;  // 제3자(법무/신탁)
    address public deathVerifier; // 사망증빙 제출 권한(오라클/법무)

    uint8 public constant THRESHOLD = 2; // 2-of-3
    bool  public heirSoloAfterTimelock;  // 상속자 단독 허용 여부(옵션)
    uint256 public timelockAfterDeath;   // 상속자 단독 실행까지 대기시간(초)

    uint256 public challengeDeadline;    // 이의기간 종료 시각
    bytes32  public lastDeathEvidence;   // 사망증빙 해시(원본은 오프체인 저장)

    event StateChanged(LifeState from, LifeState to);
    event DeathRequested(bytes32 evidenceHash, uint256 challengeDeadline);
    event DeathChallenged(address indexed by);
    event DeathFinalized();

    // -------- 트랜잭션 큐(멀티시그) --------
    struct Tx {
        address to;
        uint256 value;
        bytes data;
        bool executed;
        uint256 eta;           // (옵션) DECEASED & 상속자 단독 경로 타임락 시각
        uint8 approvalsBitmap; // bit0: owner, bit1: heir, bit2: custodian
    }
    Tx[] public txs;

    event Submitted(uint256 indexed txId, address indexed by, address indexed to, uint256 value, bytes data);
    event Approved(uint256 indexed txId, address indexed by);
    event Revoked(uint256 indexed txId, address indexed by);
    event Executed(uint256 indexed txId, bool ok, bytes ret);

    error NotKeyHolder();
    error BadState();
    error AlreadyApproved();
    error NotApproved();
    error ExecutedTx();
    error NeedMoreApprovals();
    error OwnerMustParticipate();
    error OwnerMustBeExcluded();
    error TimelockNotPassed();
    error ZeroAddress();
    error OnlyVerifier();

    bool private _locked; // 간단한 reentrancy guard

    modifier nonReentrant() {
        require(!_locked, "REENTRANCY");
        _locked = true; _;
        _locked = false;
    }
    modifier onlyKeyHolder() {
        if (!isKeyHolder(msg.sender)) revert NotKeyHolder();
        _;
    }
    modifier onlyVerifier() {
        if (msg.sender != deathVerifier) revert OnlyVerifier();
        _;
    }

    constructor(
        address _owner,
        address _heir,
        address _custodian,
        address _verifier,
        bool    _heirSoloAfterTimelock,
        uint256 _timelockAfterDeath
    ) payable {
        if (_owner == address(0) || _heir == address(0) || _custodian == address(0) || _verifier == address(0))
            revert ZeroAddress();

        owner = _owner;
        heir = _heir;
        custodian = _custodian;
        deathVerifier = _verifier;

        state = LifeState.ALIVE;
        heirSoloAfterTimelock = _heirSoloAfterTimelock;
        timelockAfterDeath = _timelockAfterDeath;
    }

    receive() external payable {}

    // -------- 뷰 --------
    function isKeyHolder(address a) public view returns (bool) {
        return (a == owner || a == heir || a == custodian);
    }
    function txCount() external view returns (uint256) { return txs.length; }
    function approvalsOf(uint256 id) public view returns (bool o, bool h, bool c) {
        Tx storage t = txs[id];
        o = (t.approvalsBitmap & 0x01) != 0;
        h = (t.approvalsBitmap & 0x02) != 0;
        c = (t.approvalsBitmap & 0x04) != 0;
    }
    function approvalsTotal(uint256 id) public view returns (uint8 total) {
        (bool o, bool h, bool c) = approvalsOf(id);
        if (o) total++; if (h) total++; if (c) total++;
    }

    // -------- 멀티시그 플로우 --------
    function submit(address to, uint256 value, bytes calldata data)
        external onlyKeyHolder returns (uint256 id)
    {
        id = txs.length;

        uint8 bitmap;
        if (msg.sender == owner)     bitmap |= 0x01;
        if (msg.sender == heir)      bitmap |= 0x02;
        if (msg.sender == custodian) bitmap |= 0x04;

        uint256 eta = 0;
        if (state == LifeState.DECEASED && heirSoloAfterTimelock && msg.sender == heir) {
            eta = block.timestamp + timelockAfterDeath;
        }

        txs.push(Tx({ to: to, value: value, data: data, executed: false, eta: eta, approvalsBitmap: bitmap }));
        emit Submitted(id, msg.sender, to, value, data);
        if (bitmap != 0) emit Approved(id, msg.sender);
    }

    function approve(uint256 id) external onlyKeyHolder {
        Tx storage t = txs[id];
        if (t.executed) revert ExecutedTx();

        uint8 bit;
        if (msg.sender == owner) bit = 0x01;
        else if (msg.sender == heir) bit = 0x02;
        else if (msg.sender == custodian) bit = 0x04;

        if ((t.approvalsBitmap & bit) != 0) revert AlreadyApproved();
        t.approvalsBitmap |= bit;

        if (state == LifeState.DECEASED && heirSoloAfterTimelock && msg.sender == heir && t.eta == 0) {
            t.eta = block.timestamp + timelockAfterDeath;
        }
        emit Approved(id, msg.sender);
    }

    function revoke(uint256 id) external onlyKeyHolder {
        Tx storage t = txs[id];
        if (t.executed) revert ExecutedTx();

        uint8 bit;
        if (msg.sender == owner) bit = 0x01;
        else if (msg.sender == heir) bit = 0x02;
        else if (msg.sender == custodian) bit = 0x04;

        if ((t.approvalsBitmap & bit) == 0) revert NotApproved();
        t.approvalsBitmap &= ~bit;
        emit Revoked(id, msg.sender);
    }

    function execute(uint256 id) external onlyKeyHolder nonReentrant {
        Tx storage t = txs[id];
        if (t.executed) revert ExecutedTx();

        if (state == LifeState.ALIVE) {
            if (approvalsTotal(id) < THRESHOLD) revert NeedMoreApprovals();
            if ((t.approvalsBitmap & 0x01) == 0) revert OwnerMustParticipate(); // owner 포함 필수
        } else if (state == LifeState.PENDING_DEATH) {
            revert BadState(); // 대기기간엔 실행 금지(정책에 맞게 조정 가능)
        } else {
            bool ownerApproved = (t.approvalsBitmap & 0x01) != 0;
            bool heirApproved  = (t.approvalsBitmap & 0x02) != 0;
            bool custApproved  = (t.approvalsBitmap & 0x04) != 0;

            if (heirSoloAfterTimelock && heirApproved && !ownerApproved && !custApproved) {
                if (t.eta == 0 || block.timestamp < t.eta) revert TimelockNotPassed();
            } else {
                if (approvalsTotal(id) < THRESHOLD) revert NeedMoreApprovals();
                if (ownerApproved) revert OwnerMustBeExcluded(); // 사망 후 owner 제외
            }
        }

        t.executed = true; // CEI
        (bool ok, bytes memory ret) = t.to.call{value: t.value}(t.data);
        emit Executed(id, ok, ret);
        require(ok, "CALL_FAILED");
    }

    // -------- 사망 플로우(오라클/법무) --------
    function requestDeath(bytes32 evidenceHash, uint256 challengePeriodSecs) external onlyVerifier {
        if (state != LifeState.ALIVE) revert BadState();
        state = LifeState.PENDING_DEATH;
        lastDeathEvidence = evidenceHash;
        challengeDeadline = block.timestamp + challengePeriodSecs;
        emit DeathRequested(evidenceHash, challengeDeadline);
        emit StateChanged(LifeState.ALIVE, LifeState.PENDING_DEATH);
    }

    function challengeDeath(bytes calldata /*counterEvidence*/) external {
        if (state != LifeState.PENDING_DEATH) revert BadState();
        state = LifeState.ALIVE;
        challengeDeadline = 0;
        emit DeathChallenged(msg.sender);
        emit StateChanged(LifeState.PENDING_DEATH, LifeState.ALIVE);
    }

    function finalizeDeath() external onlyVerifier {
        if (state != LifeState.PENDING_DEATH) revert BadState();
        require(block.timestamp >= challengeDeadline, "CHALLENGE_NOT_OVER");
        state = LifeState.DECEASED;
        emit DeathFinalized();
        emit StateChanged(LifeState.PENDING_DEATH, LifeState.DECEASED);
    }

    // -------- 관리 (ALIVE에서만) --------
    function rotateHeir(address newHeir) external {
        if (msg.sender != owner) revert NotKeyHolder();
        if (state != LifeState.ALIVE) revert BadState();
        if (newHeir == address(0)) revert ZeroAddress();
        heir = newHeir;
    }

    function setHeirSoloAfterTimelock(bool enabled, uint256 newTimelockSecs) external {
        if (msg.sender != owner) revert NotKeyHolder();
        if (state != LifeState.ALIVE) revert BadState();
        heirSoloAfterTimelock = enabled;
        timelockAfterDeath = newTimelockSecs;
    }

    function setDeathVerifier(address v) external {
        if (msg.sender != owner) revert NotKeyHolder();
        if (state != LifeState.ALIVE) revert BadState();
        if (v == address(0)) revert ZeroAddress();
        deathVerifier = v;
    }
}
