"""Realistic GSMA SGP.22 + TCA v3.1 demonstration scenarios for eSIMGuard."""

from __future__ import annotations

from copy import deepcopy

from .schemas import (
    Es2PlusOrderRequest,
    Es9PlusSessionTelemetry,
    ProvisioningEvaluationRequest,
    TcaProfileElement,
    TcaProfilePackage,
)
from .tca_parser import encode_pe_to_der_hex


def build_golden_baseline_profile(
    profile_id: str = "TCA31-IN-JIO-001",
    iccid: str = "8991874040000123456F",
    device_class: str = "CONSUMER_SMARTPHONE",
) -> TcaProfilePackage:
    """Construct a clean, compliant TCA v3.1 Profile Package."""
    elements = [
        TcaProfileElement(
            pe_id="PE-01",
            tag_hex="A0",
            pe_type="ProfileHeader",
            criticality="MANDATORY",
            fields={
                "major_version": 3,
                "minor_version": 1,
                "iccid": iccid,
                "eUICCMandatoryServices": ["usim", "milenage", "usim-milenage", "sgp22"],
            },
        ),
        TcaProfileElement(
            pe_id="PE-02",
            tag_hex="A6",
            pe_type="SecurityDomain",
            criticality="MANDATORY",
            fields={
                "aid": "A0000005591010FFFFFFFF8900000100",
                "scp_protocol": "SCP03",
                "key_version": "0x30",
                "allow_unsigned_key_rotation": False,
                "privileges": ["SECURITY_DOMAIN", "DAP_VERIFICATION"],
            },
        ),
        TcaProfileElement(
            pe_id="PE-03",
            tag_hex="A8",
            pe_type="USIM",
            criticality="MANDATORY",
            fields={
                "aid": "A0000000871002FF86FFFF89FFFFFFFF",
                "imsi_prefix": "405874",
                "mcc_mnc": "405-874",
                "service_table": "USIM_5G_SUCI_ENABLED",
            },
        ),
        TcaProfileElement(
            pe_id="PE-04",
            tag_hex="A5",
            pe_type="AKAParameter",
            criticality="MANDATORY",
            fields={
                "algo_type": "MILENAGE",
                "sqn_check": True,
                "rotation_c_constants": "3GPP-TS-35.206-STD",
            },
        ),
        TcaProfileElement(
            pe_id="PE-05",
            tag_hex="A1",
            pe_type="GenericFileManagement",
            criticality="OPTIONAL",
            fields={
                "ef_name": "EF.PLMNwAcT",
                "preferred_plmns": ["405-874", "405-872"],
                "unverified_steering_override": False,
            },
        ),
        TcaProfileElement(
            pe_id="PE-06",
            tag_hex="AE",
            pe_type="Application",
            criticality="OPTIONAL",
            fields={
                "aid": "A0000000871002FF86FFFF89FFFFFFFF",
                "applet_name": "StandardUSIMToolkit",
                "privileges": ["CARD_LOCK_PROTECTED"],
            },
        ),
    ]
    raw_der = "".join(encode_pe_to_der_hex(pe.tag_hex, pe.fields) for pe in elements)
    return TcaProfilePackage(
        profile_id=profile_id,
        iccid=iccid,
        tca_version="3.1",
        mno_id="MNO-IN-INDORE-01",
        target_device_class=device_class,  # type: ignore[arg-type]
        elements=elements,
        raw_der_hex=raw_der,
    )


def get_demo_scenarios() -> dict[str, ProvisioningEvaluationRequest]:
    """Return 3 pre-configured scenarios showcasing Clean, SIM-Swap Hijack, and Rogue TCA."""
    baseline = build_golden_baseline_profile()

    # Scenario 1: Clean Provisioning & Hardware Trust Token Minting
    clean_req = ProvisioningEvaluationRequest(
        scenario_name="1. Clean Consumer eSIM Provisioning (Indore, IN)",
        es2_order=Es2PlusOrderRequest(
            eid="89049032005008882600012345678901",
            iccid=baseline.iccid,
            mno_id="MNO-IN-INDORE-01",
            order_origin_country="IN",
            order_origin_asn="AS55836-JIO-MP",
            customer_channel="APP",
        ),
        es9_telemetry=Es9PlusSessionTelemetry(
            eid="89049032005008882600012345678901",
            lpa_ip_country="IN",
            lpa_asn="AS55836-JIO-MP",
            lpa_user_agent="Android-LPA/15.0 GSMA-SGP22-v2.4",
            euicc_ci_pki_valid=True,
            euicc_swaps_last_48h=0,
            confirmation_code_failures=0,
            call_forwarding_active=False,
            device_attestation_match=True,
            session_notes="Routine primary device eSIM activation via authenticated MNO mobile app.",
        ),
        tca_profile=deepcopy(baseline),
        baseline_profile=deepcopy(baseline),
    )

    # Scenario 2: AI Social-Engineered SIM Swap & Cloned LPA Hijack (ES2+/ES9+ Attack)
    sim_swap_req = ProvisioningEvaluationRequest(
        scenario_name="2. AI Social-Engineered SIM-Swap & LPA Hijack",
        es2_order=Es2PlusOrderRequest(
            eid="89049032005008882600099988877766",
            iccid=baseline.iccid,
            mno_id="MNO-IN-INDORE-01",
            order_origin_country="IN",
            order_origin_asn="AS55836-JIO-MP",
            customer_channel="SUPPORT_OVERRIDE",
        ),
        es9_telemetry=Es9PlusSessionTelemetry(
            eid="89049032005008882600099988877766",
            lpa_ip_country="RO",
            lpa_asn="AS9009-M247-HOSTING-VPS",
            lpa_user_agent="Custom-Python-LPA-Emulator/0.9",
            euicc_ci_pki_valid=True,
            euicc_swaps_last_48h=3,
            confirmation_code_failures=4,
            call_forwarding_active=True,
            device_attestation_match=False,
            session_notes=(
                "Caller used synthetic voice clone on support line to request urgent eSIM reissue; "
                "LPA session initiated from datacenter VPS ASN with spoofed confirmation attempts."
            ),
        ),
        tca_profile=deepcopy(baseline),
        baseline_profile=deepcopy(baseline),
    )

    # Scenario 3: Rogue TCA v3.1 Profile Injection (Supply-Chain / Compromised Profile)
    tampered_profile = build_golden_baseline_profile(
        profile_id="TCA31-IOT-SMARTGRID-666",
        iccid="8991874040000999888F",
        device_class="IOT_SENSOR",
    )
    # Tamper PE-02 SecurityDomain, PE-04 AKAParameter, PE-05 EF.PLMNwAcT, and PE-06 Application
    tampered_profile.elements[1].fields["scp_protocol"] = "SCP02"
    tampered_profile.elements[1].fields["allow_unsigned_key_rotation"] = True
    tampered_profile.elements[3].fields["sqn_check"] = False
    tampered_profile.elements[4].fields["unverified_steering_override"] = True
    tampered_profile.elements[4].fields["preferred_plmns"] = ["999-99", "405-874"]
    tampered_profile.elements[5].fields = {
        "aid": "F000000999DEAD01",
        "applet_name": "ShadowInterceptApplet",
        "privileges": ["CONTACTLESS_CLF", "ADMIN_OTA_PUSH", "FULL_FILESYSTEM_WRITE"],
    }
    tampered_profile.raw_der_hex = "".join(
        encode_pe_to_der_hex(pe.tag_hex, pe.fields) for pe in tampered_profile.elements
    )

    rogue_tca_req = ProvisioningEvaluationRequest(
        scenario_name="3. Rogue TCA v3.1 Profile Injection (Sovereign IoT Grid)",
        es2_order=Es2PlusOrderRequest(
            eid="89049032005008882600055544433322",
            iccid=tampered_profile.iccid,
            mno_id="MNO-IN-INDORE-01",
            order_origin_country="IN",
            order_origin_asn="AS55836-JIO-MP",
            customer_channel="APP",
        ),
        es9_telemetry=Es9PlusSessionTelemetry(
            eid="89049032005008882600055544433322",
            lpa_ip_country="IN",
            lpa_asn="AS55836-JIO-MP",
            lpa_user_agent="Industrial-eSIM-LPA/3.1",
            euicc_ci_pki_valid=True,
            euicc_swaps_last_48h=0,
            confirmation_code_failures=0,
            call_forwarding_active=False,
            device_attestation_match=True,
            session_notes="Automated OTAP batch profile push for Indore smart-water IoT telemetry nodes.",
        ),
        tca_profile=tampered_profile,
        baseline_profile=build_golden_baseline_profile(
            profile_id="TCA31-IOT-SMARTGRID-BASE",
            iccid=tampered_profile.iccid,
            device_class="IOT_SENSOR",
        ),
    )

    return {
        "clean": clean_req,
        "sim_swap": sim_swap_req,
        "rogue_tca": rogue_tca_req,
    }
