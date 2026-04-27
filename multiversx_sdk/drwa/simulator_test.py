from multiversx_sdk.drwa.simulator import (
    ComplianceSimulationInput,
    ComplianceSimulationParticipant,
    ComplianceSimulationPolicy,
    ComplianceSimulator,
)


def test_compliance_simulator_allows_non_regulated_token() -> None:
    sim = ComplianceSimulator()
    result = sim.simulate(
        ComplianceSimulationInput(
            policy=ComplianceSimulationPolicy(regulated=False),
            sender=ComplianceSimulationParticipant(),
            receiver=ComplianceSimulationParticipant(),
        )
    )

    assert result.pass_ is True
    assert result.denials == []


def test_compliance_simulator_denies_paused_token() -> None:
    sim = ComplianceSimulator()
    result = sim.simulate(
        ComplianceSimulationInput(
            policy=ComplianceSimulationPolicy(regulated=True, global_pause=True),
            sender=ComplianceSimulationParticipant(),
            receiver=ComplianceSimulationParticipant(),
        )
    )

    assert result.pass_ is False
    assert result.denials == ["DRWA_TOKEN_PAUSED"]


def test_compliance_simulator_uses_registered_policy() -> None:
    sim = ComplianceSimulator()
    sim.register_policy(
        ComplianceSimulationPolicy(
            token_identifier="CARBON-123",
            regulated=True,
            travel_rule_required=True,
            allowed_jurisdictions=["SG"],
        )
    )

    result = sim.simulate(
        ComplianceSimulationInput(
            token_identifier="CARBON-123",
            sender=ComplianceSimulationParticipant(
                kyc_approved=True,
                aml_approved=True,
                travel_rule_attested=True,
                jurisdiction="SG",
            ),
            receiver=ComplianceSimulationParticipant(
                kyc_approved=True,
                aml_approved=True,
                travel_rule_attested=False,
                jurisdiction="US",
            ),
        )
    )

    assert result.pass_ is False
    assert result.denials == ["DRWA_TRAVEL_RULE_REQUIRED", "DRWA_JURISDICTION_BLOCKED"]
