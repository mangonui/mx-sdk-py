from multiversx_sdk.mrv import decode_mrv_denial, is_mrv_failure, parse_mrv_denial


def test_parse_mrv_denial():
    denial = parse_mrv_denial("GSOC_BUNDLE_HASH_MISMATCH")

    assert denial is not None
    assert denial.domain == "mrv"
    assert denial.identifier == "GSOC_BUNDLE_HASH_MISMATCH"
    assert denial.code == "gsoc_bundle_hash_mismatch"


def test_decode_mrv_denial():
    denial = decode_mrv_denial(
        {
            "txHash": "abc",
            "mrv": {
                "denialCode": "ORACLE_NOT_AUTHORIZED",
                "denialMessage": "ORACLE_NOT_AUTHORIZED",
                "denialContext": "oracle",
            },
        }
    )

    assert denial is not None
    assert denial.code == "oracle_not_authorized"
    assert denial.tx_hash == "abc"
    assert denial.denial_context == "oracle"


def test_is_mrv_failure():
    assert is_mrv_failure({"returnMessage": "ITMO_SERIAL_REQUIRED"})
    assert not is_mrv_failure({"returnMessage": "generic failure"})
