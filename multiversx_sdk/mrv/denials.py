import re
from dataclasses import dataclass
from typing import Any, Optional


_KNOWN_DENIAL_CODES = {
    "GSOC_BUNDLE_HASH_MISMATCH":  "gsoc_bundle_hash_mismatch",
    "GSOC_BUNDLE_NOT_REGISTERED": "gsoc_bundle_not_registered",
    "GSOC_VERIFIER_NOT_APPROVED": "gsoc_verifier_not_approved",
    "DNA_PROJECT_REF_REQUIRED":   "dna_project_ref_required",
    "ITMO_SERIAL_REQUIRED":       "itmo_serial_required",
    "SERIAL_RESERVATION_FAILED":  "serial_reservation_failed",
    "SERIAL_NOT_RESERVED":        "serial_not_reserved",
    "DUPLICATE_SERIAL":           "duplicate_serial",
    "SERIAL_ALREADY_RETIRED":     "serial_already_retired",
    "DEVICE_NOT_REGISTERED":      "device_not_registered",
    "INVALID_DEVICE_SIGNATURE":   "invalid_device_signature",
    "ORACLE_NOT_AUTHORIZED":      "oracle_not_authorized",
}

_DENIAL_PATTERN = re.compile(
    r"\b(GSOC_BUNDLE_HASH_MISMATCH|GSOC_BUNDLE_NOT_REGISTERED|GSOC_VERIFIER_NOT_APPROVED|DNA_PROJECT_REF_REQUIRED|ITMO_SERIAL_REQUIRED|SERIAL_RESERVATION_FAILED|SERIAL_NOT_RESERVED|DUPLICATE_SERIAL|SERIAL_ALREADY_RETIRED|DEVICE_NOT_REGISTERED|INVALID_DEVICE_SIGNATURE|ORACLE_NOT_AUTHORIZED)\b"
)


@dataclass
class MrvDenial:
    domain: str
    identifier: str
    code: str
    message: str
    denial_context: str = ""
    tx_hash: str = ""


def parse_mrv_denial(message: Optional[str]) -> Optional[MrvDenial]:
    if not message:
        return None

    match = _DENIAL_PATTERN.search(message)
    if not match:
        return None

    identifier = match.group(0)
    return MrvDenial(
        domain="mrv",
        identifier=identifier,
        code=_KNOWN_DENIAL_CODES[identifier],
        message=message,
    )


def decode_mrv_denial(payload: Any) -> Optional[MrvDenial]:
    if payload is None:
        return None

    if hasattr(payload, "raw"):
        payload = payload.raw

    if not isinstance(payload, dict):
        return None

    mrv = payload.get("mrv")
    if isinstance(mrv, dict):
        identifier = mrv.get("denialCode")
        if identifier in _KNOWN_DENIAL_CODES:
            denial = MrvDenial(
                domain="mrv",
                identifier=identifier,
                code=_KNOWN_DENIAL_CODES[identifier],
                message=mrv.get("denialMessage", identifier),
                denial_context=mrv.get("denialContext", ""),
                tx_hash=mrv.get("txHash", payload.get("txHash", "")),
            )
            return denial

    for key in ("returnMessage", "message", "error"):
        denial = parse_mrv_denial(payload.get(key))
        if denial:
            denial.tx_hash = payload.get("txHash", "")
            return denial

    return None


def is_mrv_failure(payload: Any) -> bool:
    return decode_mrv_denial(payload) is not None
