import re
from dataclasses import dataclass
from typing import Any, Optional


# Canonical protocol codes (emitted by mx-chain-vm-common-go gate) and legacy
# aliases.  Must stay in sync with mx-sdk-go/drwa/compliance.go and
# mx-sdk-js-core/src/drwa/denialReason.ts so all three SDKs produce identical
# canonical identifiers for every denial code.
_KNOWN_DENIAL_CODES = {
    # Canonical protocol codes
    "DRWA_KYC_REQUIRED":           "kyc_required",
    "DRWA_AML_BLOCKED":            "aml_blocked",
    "DRWA_JURISDICTION_BLOCKED":   "jurisdiction_blocked",
    "DRWA_INVESTOR_CLASS_BLOCKED": "investor_class_blocked",
    "DRWA_TOKEN_PAUSED":           "token_paused",
    "DRWA_TRANSFER_LOCKED":        "transfer_locked",
    "DRWA_RECEIVE_LOCKED":         "receive_locked",
    "DRWA_AUDITOR_REQUIRED":       "auditor_required",
    "DRWA_ASSET_EXPIRED":          "asset_expired",
    "DRWA_TRAVEL_RULE_REQUIRED":   "travel_rule_required",
    "DRWA_SANCTIONS_MATCH":        "sanctions_match",
    "DRWA_WIND_DOWN_ACTIVE":       "wind_down_active",
    "DRWA_COMPLIANCE_STATE_MISSING": "compliance_state_missing",
    "DRWA_POLICY_NOT_SYNCED":      "policy_not_synced",
    # Legacy aliases — map to the same SDK code as the canonical form above
    "DRWA_KYB_REQUIRED":              "kyc_required",              # alias of KYC_REQUIRED
    "DRWA_TOKEN_EXPIRED":             "asset_expired",             # alias of ASSET_EXPIRED
    "DRWA_GLOBAL_PAUSE":              "token_paused",              # alias of TOKEN_PAUSED
    "DRWA_AUDITOR_APPROVAL_REQUIRED": "auditor_required",          # alias of AUDITOR_REQUIRED
    "DRWA_METADATA_PROTECTED":        "auditor_required",          # alias of AUDITOR_REQUIRED
    "DRWA_HOLDER_NOT_ALLOWED":        "kyc_required",              # alias of KYC_REQUIRED
    "DRWA_RECIPIENT_NOT_ALLOWED":     "kyc_required",              # alias of KYC_REQUIRED
    "DRWA_SENDER_NOT_ALLOWED":        "kyc_required",              # alias of KYC_REQUIRED
}

_DENIAL_PATTERN = re.compile(r"\bDRWA_[A-Z0-9_]+\b")


@dataclass
class DrwaDenial:
    domain: str
    identifier: str
    code: str
    message: str
    denial_context: str = ""
    tx_hash: str = ""


def parse_drwa_denial(message: Optional[str]) -> Optional[DrwaDenial]:
    if not message:
        return None

    match = _DENIAL_PATTERN.search(message)
    if not match:
        return None

    identifier = match.group(0)
    return DrwaDenial(
        domain="drwa",
        identifier=identifier,
        code=_KNOWN_DENIAL_CODES.get(identifier, identifier.removeprefix("DRWA_").lower()),
        message=message,
    )


def decode_drwa_denial(payload: Any) -> Optional[DrwaDenial]:
    if payload is None:
        return None

    if hasattr(payload, "raw"):
        payload = payload.raw

    if not isinstance(payload, dict):
        return None

    drwa = payload.get("drwa")
    if isinstance(drwa, dict):
        identifier = drwa.get("denialCode") or drwa.get("error")
        denial = parse_drwa_denial(identifier)
        if denial:
            denial.message = drwa.get("denialMessage", denial.message)
            denial.denial_context = drwa.get("denialContext", "")
            denial.tx_hash = drwa.get("txHash", payload.get("txHash", ""))
            return denial

    for key in ("returnMessage", "message", "error"):
        denial = parse_drwa_denial(payload.get(key))
        if denial:
            denial.tx_hash = payload.get("txHash", "")
            return denial

    return None


def is_regulated_failure(payload: Any) -> bool:
    return decode_drwa_denial(payload) is not None
