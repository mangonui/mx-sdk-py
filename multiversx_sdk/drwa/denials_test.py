from multiversx_sdk.drwa import decode_drwa_denial, parse_drwa_denial


def test_parse_drwa_denial():
    denial = parse_drwa_denial("DRWA_KYC_REQUIRED")

    assert denial is not None
    assert denial.domain == "drwa"
    assert denial.identifier == "DRWA_KYC_REQUIRED"
    assert denial.code == "kyc_required"


def test_decode_drwa_denial():
    denial = decode_drwa_denial(
        {
            "txHash": "abc",
            "drwa": {
                "denialCode": "DRWA_GLOBAL_PAUSE",
                "denialMessage": "DRWA_GLOBAL_PAUSE",
                "denialContext": "destination",
            },
        }
    )

    assert denial is not None
    assert denial.code == "token_paused"
    assert denial.tx_hash == "abc"
    assert denial.denial_context == "destination"


def test_parse_drwa_denial_for_extended_compliance_codes():
    denial = parse_drwa_denial("execution failed: DRWA_TRAVEL_RULE_REQUIRED downstream")

    assert denial is not None
    assert denial.identifier == "DRWA_TRAVEL_RULE_REQUIRED"
    assert denial.code == "travel_rule_required"
