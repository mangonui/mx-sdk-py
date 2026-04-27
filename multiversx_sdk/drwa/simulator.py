from dataclasses import dataclass, field


@dataclass
class ComplianceSimulationPolicy:
    regulated: bool
    token_identifier: str = ""
    global_pause: bool = False
    strict_auditor_mode: bool = False
    travel_rule_required: bool = False
    sanctions_screening_enabled: bool = False
    wind_down_initiated: bool = False
    allowed_investor_classes: list[str] = field(default_factory=list)
    allowed_jurisdictions: list[str] = field(default_factory=list)


@dataclass
class ComplianceSimulationParticipant:
    address: str = ""
    kyc_approved: bool = False
    aml_approved: bool = False
    investor_class: str = ""
    jurisdiction: str = ""
    auditor_authorized: bool = False
    travel_rule_attested: bool = False
    sanctions_cleared: bool = False
    transfer_locked: bool = False
    receive_locked: bool = False
    lock_until_round: int = 0
    expiry_round: int = 0


@dataclass
class ComplianceSimulationInput:
    sender: ComplianceSimulationParticipant
    receiver: ComplianceSimulationParticipant
    token_identifier: str = ""
    policy: ComplianceSimulationPolicy | None = None
    current_round: int = 0


@dataclass
class ComplianceSimulationResult:
    pass_: bool
    denials: list[str]


class ComplianceSimulator:
    def __init__(self) -> None:
        self._policies: dict[str, ComplianceSimulationPolicy] = {}

    def register_policy(self, policy: ComplianceSimulationPolicy) -> None:
        if policy.token_identifier:
            self._policies[policy.token_identifier] = policy

    def simulate(self, item: ComplianceSimulationInput) -> ComplianceSimulationResult:
        policy = item.policy or self._policies.get(item.token_identifier)
        if policy is None or not policy.regulated:
            return ComplianceSimulationResult(pass_=True, denials=[])

        if policy.global_pause:
            return ComplianceSimulationResult(pass_=False, denials=["DRWA_TOKEN_PAUSED"])

        if policy.wind_down_initiated:
            return ComplianceSimulationResult(pass_=False, denials=["DRWA_WIND_DOWN_ACTIVE"])

        denials: list[str] = []

        def append_if_missing(identifier: str, condition: bool) -> None:
            if condition and identifier not in denials:
                denials.append(identifier)

        append_if_missing("DRWA_KYC_REQUIRED", (not item.sender.kyc_approved) or (not item.receiver.kyc_approved))
        append_if_missing("DRWA_AML_BLOCKED", (not item.sender.aml_approved) or (not item.receiver.aml_approved))
        append_if_missing(
            "DRWA_ASSET_EXPIRED",
            (item.sender.expiry_round > 0 and item.current_round >= item.sender.expiry_round)
            or (item.receiver.expiry_round > 0 and item.current_round >= item.receiver.expiry_round),
        )
        append_if_missing(
            "DRWA_TRANSFER_LOCKED",
            item.sender.transfer_locked
            or (item.sender.lock_until_round > 0 and item.current_round < item.sender.lock_until_round),
        )
        append_if_missing("DRWA_RECEIVE_LOCKED", item.receiver.receive_locked)
        append_if_missing(
            "DRWA_AUDITOR_REQUIRED",
            policy.strict_auditor_mode
            and ((not item.sender.auditor_authorized) or (not item.receiver.auditor_authorized)),
        )
        append_if_missing(
            "DRWA_TRAVEL_RULE_REQUIRED",
            policy.travel_rule_required
            and ((not item.sender.travel_rule_attested) or (not item.receiver.travel_rule_attested)),
        )
        append_if_missing(
            "DRWA_SANCTIONS_MATCH",
            policy.sanctions_screening_enabled
            and ((not item.sender.sanctions_cleared) or (not item.receiver.sanctions_cleared)),
        )
        append_if_missing(
            "DRWA_INVESTOR_CLASS_BLOCKED",
            bool(policy.allowed_investor_classes)
            and (
                item.sender.investor_class not in policy.allowed_investor_classes
                or item.receiver.investor_class not in policy.allowed_investor_classes
            ),
        )
        append_if_missing(
            "DRWA_JURISDICTION_BLOCKED",
            bool(policy.allowed_jurisdictions)
            and (
                item.sender.jurisdiction not in policy.allowed_jurisdictions
                or item.receiver.jurisdiction not in policy.allowed_jurisdictions
            ),
        )

        return ComplianceSimulationResult(pass_=not denials, denials=denials)
