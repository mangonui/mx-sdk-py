import pytest

from multiversx_sdk.drwa.records import (
    AttestationRecord,
    AuthActionKind,
    AuthActionRecord,
    decode_holder_auditor_authorization_record,
    decode_holder_mirror_record,
    decode_holder_profile_record,
)


def test_decode_holder_mirror_record():
    body = (
        u64(7)
        + string("approved")
        + string("clear")
        + string("QIB")
        + string("SG")
        + u64(99)
        + boolean(True)
        + boolean(False)
        + boolean(False)
        + u64(4)
    )

    record = decode_holder_mirror_record(body)

    assert record.holder_policy_version == 7
    assert record.kyc_status == "approved"
    assert record.aml_status == "clear"
    assert record.investor_class == "QIB"
    assert record.jurisdiction_code == "SG"
    assert record.expiry_round == 99
    assert record.transfer_locked is True
    assert record.receive_locked is False
    assert record.auditor_authorized is False
    assert record.policy_version_evaluated == 4


def test_decode_holder_profile_record():
    body = u64(3) + string("pending") + string("review") + string("ACCREDITED") + string("IN") + u64(44)

    record = decode_holder_profile_record(body)

    assert record.holder_profile_version == 3
    assert record.kyc_status == "pending"
    assert record.aml_status == "review"
    assert record.investor_class == "ACCREDITED"
    assert record.jurisdiction_code == "IN"
    assert record.expiry_round == 44


def test_decode_holder_auditor_authorization_record():
    record = decode_holder_auditor_authorization_record(u64(11) + boolean(True))

    assert record.holder_auditor_authorization_version == 11
    assert record.auditor_authorized is True


def test_decode_holder_mirror_record_rejects_trailing_bytes():
    body = (
        u64(1)
        + string("approved")
        + string("clear")
        + string("QIB")
        + string("SG")
        + u64(2)
        + boolean(False)
        + boolean(False)
        + boolean(False)
        + b"\xff"
    )

    with pytest.raises(ValueError, match="holder mirror record has 1 trailing bytes"):
        decode_holder_mirror_record(body)


def test_typed_attestation_and_auth_action_records():
    attestation = AttestationRecord(
        token_id="CARBON-123",
        subject=b"\x01" * 32,
        attestation_type="kyc",
        evidence_hash="hash-1",
        approved=True,
        attested_round=12,
    )
    action = AuthActionRecord(kind=AuthActionKind.CHANGE_QUORUM, new_quorum=3)

    assert attestation.token_id == "CARBON-123"
    assert action.kind == AuthActionKind.CHANGE_QUORUM


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


def boolean(value: bool) -> bytes:
    return b"\x01" if value else b"\x00"
