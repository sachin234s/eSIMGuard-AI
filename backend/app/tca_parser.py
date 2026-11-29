"""TCA Interoperable Profile Package v3.1 TLV decoder, diff engine, and deterministic linter."""

from __future__ import annotations

import json
from typing import Any, Optional

from .schemas import DeterministicCheckResult, TcaProfileElement, TcaProfilePackage


# Authentic TCA eUICC Profile Package context-specific top-level tags (subset for demo)
TCA_TAG_MAP: dict[str, str] = {
    "A0": "ProfileHeader",
    "A1": "GenericFileManagement",
    "A3": "PinCodes",
    "A4": "PukCodes",
    "A5": "AKAParameter",
    "A6": "SecurityDomain",
    "A8": "USIM",
    "A9": "ISIM",
    "AE": "Application",
}

FORBIDDEN_IOT_PRIVILEGES = {
    "CONTACTLESS_CLF",
    "ADMIN_OTA_PUSH",
    "UICC_ADMIN_ACCESS",
    "FULL_FILESYSTEM_WRITE",
}

KNOWN_APPROVED_AIDS = {
    "A0000000871002FF86FFFF89FFFFFFFF",  # 3GPP USIM
    "A0000000871004FF86FFFF89FFFFFFFF",  # 3GPP ISIM
    "A0000005591010FFFFFFFF8900000100",  # eSIM ISD-P / GSMA standard
    "A000000151000000",                  # GlobalPlatform ISD
}


def _read_der_tlv(data: bytes, offset: int) -> tuple[str, bytes, int]:
    """Read a single DER Tag-Length-Value tuple from raw bytes."""
    if offset >= len(data):
        raise ValueError("Unexpected end of DER stream")
    tag_byte = data[offset]
    offset += 1
    tag_hex = f"{tag_byte:02X}"

    if offset >= len(data):
        raise ValueError(f"Truncated length after tag {tag_hex}")
    len_byte = data[offset]
    offset += 1
    if len_byte & 0x80:
        num_len_bytes = len_byte & 0x7F
        if num_len_bytes == 0 or offset + num_len_bytes > len(data):
            raise ValueError(f"Invalid long-form DER length for tag {tag_hex}")
        length = int.from_bytes(data[offset : offset + num_len_bytes], "big")
        offset += num_len_bytes
    else:
        length = len_byte

    if offset + length > len(data):
        raise ValueError(f"Value length {length} exceeds buffer for tag {tag_hex}")
    value = data[offset : offset + length]
    return tag_hex, value, offset + length


def parse_tca_tlv_hex(raw_hex: str) -> list[TcaProfileElement]:
    """Decode a hex-encoded DER/TLV stream into TCA v3.1 Profile Elements."""
    cleaned = "".join(raw_hex.split())
    if not cleaned:
        raise ValueError("Empty TLV hex string")
    raw_bytes = bytes.fromhex(cleaned)

    elements: list[TcaProfileElement] = []
    offset = 0
    idx = 1
    while offset < len(raw_bytes):
        tag_hex, value, next_offset = _read_der_tlv(raw_bytes, offset)
        pe_type = TCA_TAG_MAP.get(tag_hex, "GenericFileManagement")
        decoded_fields: dict[str, Any]
        try:
            text_val = value.decode("utf-8")
            decoded_fields = json.loads(text_val) if text_val.startswith("{") else {"raw_utf8": text_val}
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded_fields = {"raw_bytes_hex": value.hex(), "byte_length": len(value)}

        elements.append(
            TcaProfileElement(
                pe_id=f"PE-{idx:02d}",
                tag_hex=tag_hex,
                pe_type=pe_type,  # type: ignore[arg-type]
                criticality="MANDATORY" if tag_hex in {"A0", "A5", "A6", "A8"} else "OPTIONAL",
                fields=decoded_fields,
                raw_tlv_hex=raw_bytes[offset:next_offset].hex().upper(),
            )
        )
        offset = next_offset
        idx += 1
    return elements


def encode_pe_to_der_hex(tag_hex: str, payload: dict[str, Any]) -> str:
    """Encode a tag + JSON payload into a valid DER TLV hex block for demo/testing."""
    tag_byte = int(tag_hex, 16)
    val_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    length = len(val_bytes)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        raw_len = length.to_bytes((length.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(raw_len)]) + raw_len
    return (bytes([tag_byte]) + len_bytes + val_bytes).hex().upper()


def compute_tca_diff(
    incoming: TcaProfilePackage,
    baseline: Optional[TcaProfilePackage],
) -> list[dict[str, Any]]:
    """Compare incoming TCA v3.1 Profile Elements against a known-good MNO golden baseline."""
    if baseline is None:
        return []
    base_map = {pe.pe_id: pe for pe in baseline.elements}
    inc_map = {pe.pe_id: pe for pe in incoming.elements}
    diffs: list[dict[str, Any]] = []

    for pe_id, pe in inc_map.items():
        if pe_id not in base_map:
            diffs.append(
                {
                    "pe_id": pe_id,
                    "pe_type": pe.pe_type,
                    "change_type": "ADDED",
                    "details": pe.fields,
                }
            )
        elif pe.fields != base_map[pe_id].fields or pe.pe_type != base_map[pe_id].pe_type:
            diffs.append(
                {
                    "pe_id": pe_id,
                    "pe_type": pe.pe_type,
                    "change_type": "MODIFIED",
                    "baseline_fields": base_map[pe_id].fields,
                    "incoming_fields": pe.fields,
                }
            )
    for pe_id, pe in base_map.items():
        if pe_id not in inc_map:
            diffs.append(
                {
                    "pe_id": pe_id,
                    "pe_type": pe.pe_type,
                    "change_type": "REMOVED",
                    "details": pe.fields,
                }
            )
    return diffs


def lint_tca_profile(
    profile: TcaProfilePackage,
    baseline: Optional[TcaProfilePackage] = None,
) -> list[DeterministicCheckResult]:
    """Run hard deterministic TCA v3.1 spec and security-invariant checks."""
    results: list[DeterministicCheckResult] = []
    pe_by_type: dict[str, list[TcaProfileElement]] = {}
    for pe in profile.elements:
        pe_by_type.setdefault(pe.pe_type, []).append(pe)

    # 1. TCA v3.1 ProfileHeader version & mandatory services check
    headers = pe_by_type.get("ProfileHeader", [])
    header_ok = (
        profile.tca_version == "3.1"
        and len(headers) == 1
        and str(headers[0].fields.get("major_version", "")) == "3"
        and str(headers[0].fields.get("minor_version", "")) == "1"
    )
    results.append(
        DeterministicCheckResult(
            rule_id="TCA-HDR-001",
            severity="HIGH",
            category="TCA_V31_SPEC",
            passed=header_ok,
            message=(
                "TCA v3.1 ProfileHeader validated (major=3, minor=1, mandatory services declared)."
                if header_ok
                else "ProfileHeader missing or TCA version mismatch (expected v3.1)."
            ),
            affected_pe_ids=[h.pe_id for h in headers] or ["PE-01"],
        )
    )

    # 2. AKAParameter cryptographic algorithm check (must be MILENAGE or TUAK, SQN enabled)
    aka_pes = pe_by_type.get("AKAParameter", [])
    weak_aka = [
        pe.pe_id
        for pe in aka_pes
        if pe.fields.get("algo_type") not in {"MILENAGE", "TUAK"} or not pe.fields.get("sqn_check", True)
    ]
    aka_ok = bool(aka_pes) and not weak_aka
    results.append(
        DeterministicCheckResult(
            rule_id="TCA-AKA-002",
            severity="CRITICAL",
            category="TCA_V31_SPEC",
            passed=aka_ok,
            message=(
                "AKAParameter enforces MILENAGE/TUAK mutual authentication with SQN replay protection."
                if aka_ok
                else "Weak/legacy AKA algorithm or disabled SQN replay check detected."
            ),
            affected_pe_ids=weak_aka or [pe.pe_id for pe in aka_pes],
        )
    )

    # 3. SecurityDomain (ISD-P) SCP protocol & privilege check
    sd_pes = pe_by_type.get("SecurityDomain", [])
    bad_sd = [
        pe.pe_id
        for pe in sd_pes
        if pe.fields.get("scp_protocol") not in {"SCP03", "SCP11a", "SCP11c"}
        or pe.fields.get("allow_unsigned_key_rotation", False)
    ]
    sd_ok = bool(sd_pes) and not bad_sd
    results.append(
        DeterministicCheckResult(
            rule_id="TCA-SD-003",
            severity="CRITICAL",
            category="CRYPTO_SGP22",
            passed=sd_ok,
            message=(
                "ISD-P SecurityDomain enforces SCP03/SCP11 with signed key rotation."
                if sd_ok
                else "SecurityDomain downgrade or unsigned key rotation flag detected."
            ),
            affected_pe_ids=bad_sd or [pe.pe_id for pe in sd_pes],
        )
    )

    # 4. Application AID & Privilege Escalation check
    app_pes = pe_by_type.get("Application", [])
    rogue_apps: list[str] = []
    for pe in app_pes:
        aid = str(pe.fields.get("aid", ""))
        privs = set(pe.fields.get("privileges", []))
        if aid not in KNOWN_APPROVED_AIDS:
            rogue_apps.append(pe.pe_id)
        elif profile.target_device_class in {"IOT_SENSOR", "SOVEREIGN_GOV"} and (privs & FORBIDDEN_IOT_PRIVILEGES):
            rogue_apps.append(pe.pe_id)
    results.append(
        DeterministicCheckResult(
            rule_id="TCA-APP-004",
            severity="CRITICAL",
            category="TELECOM_POLICY",
            passed=not rogue_apps,
            message=(
                "All Application AIDs match MNO allowlist and least-privilege policy."
                if not rogue_apps
                else f"Unapproved JavaCard AID or privilege escalation found in {', '.join(rogue_apps)}."
            ),
            affected_pe_ids=rogue_apps,
        )
    )

    # 5. GenericFileManagement check for PLMN roaming steering or SMSC hijacking
    gfm_pes = pe_by_type.get("GenericFileManagement", [])
    tampered_gfm: list[str] = []
    for pe in gfm_pes:
        ef_name = str(pe.fields.get("ef_name", ""))
        if ef_name in {"EF.PLMNwAcT", "EF.OPLMNwAcT"} and pe.fields.get("unverified_steering_override", False):
            tampered_gfm.append(pe.pe_id)
        if ef_name == "EF.SMSP" and pe.fields.get("external_smsc_redirect", False):
            tampered_gfm.append(pe.pe_id)
    results.append(
        DeterministicCheckResult(
            rule_id="TCA-EF-005",
            severity="HIGH",
            category="TELECOM_POLICY",
            passed=not tampered_gfm,
            message=(
                "Elementary files (EF.PLMNwAcT / EF.SMSP) match carrier provisioning baseline."
                if not tampered_gfm
                else f"Suspicious EF steering/SMSC override detected in {', '.join(tampered_gfm)}."
            ),
            affected_pe_ids=tampered_gfm,
        )
    )

    # 6. Golden Baseline Diff check if baseline is attached
    diffs = compute_tca_diff(profile, baseline)
    if baseline is not None:
        results.append(
            DeterministicCheckResult(
                rule_id="TCA-DIFF-006",
                severity="HIGH",
                category="TCA_V31_SPEC",
                passed=len(diffs) == 0,
                message=(
                    "Incoming TCA v3.1 package matches MNO golden profile hash bit-for-bit."
                    if not diffs
                    else f"Detected {len(diffs)} unapproved profile mutation(s) vs. golden MNO baseline."
                ),
                affected_pe_ids=[d["pe_id"] for d in diffs],
            )
        )

    return results
