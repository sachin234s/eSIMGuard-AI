"""Cryptographic engine simulating GSMA SGP.22 CI/SM-DP+/eUICC PKI and ES256 DPI Trust Tokens."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from typing import Any

import jwt
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .schemas import DpiTrustCredential, TcaProfilePackage


class Sgp22CryptoAuthority:
    """Ephemeral GSMA-style CI -> SM-DP+ -> eUICC PKI and Trust Broker key manager."""

    def __init__(self) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        self.ci_key = ec.generate_private_key(ec.SECP256R1())
        ci_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GSMA-Sim-CI-2036"),
                x509.NameAttribute(NameOID.COMMON_NAME, "eSIMGuard Root CI (P-256)"),
            ]
        )
        self.ci_cert = (
            x509.CertificateBuilder()
            .subject_name(ci_subject)
            .issuer_name(ci_subject)
            .public_key(self.ci_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .sign(self.ci_key, hashes.SHA256())
        )

        # SM-DP+ Auth & Profile Binding keypair signed by CI
        self.dp_key = ec.generate_private_key(ec.SECP256R1())
        dp_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "eSIMGuard Sovereign SM-DP+"),
                x509.NameAttribute(NameOID.COMMON_NAME, "smdp.esimguard.in"),
            ]
        )
        self.dp_cert = (
            x509.CertificateBuilder()
            .subject_name(dp_subject)
            .issuer_name(ci_subject)
            .public_key(self.dp_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1095))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(self.ci_key, hashes.SHA256())
        )

        # Trust Broker ES256 keypair for issuing verifiable DPI Hardware Trust JWTs
        self.trust_broker_key = ec.generate_private_key(ec.SECP256R1())
        self.trust_broker_public_pem = self.trust_broker_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def _issue_euicc_keypair(self, eid: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        now = dt.datetime.now(dt.timezone.utc)
        euicc_key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "eUICC Hardware Root"),
                x509.NameAttribute(NameOID.SERIAL_NUMBER, eid),
                x509.NameAttribute(NameOID.COMMON_NAME, f"eUICC-{eid[-8:]}"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ci_cert.subject)
            .public_key(euicc_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(self.ci_key, hashes.SHA256())
        )
        return euicc_key, cert

    def perform_sgp22_mutual_auth(self, eid: str, ci_pki_valid: bool) -> dict[str, Any]:
        """Run real ECDSA P-256 challenge-response between SM-DP+ and eUICC."""
        euicc_challenge = os.urandom(16)
        server_challenge = os.urandom(16)
        transaction_id = hashlib.sha256(euicc_challenge + server_challenge).hexdigest()[:24].upper()

        euicc_key, euicc_cert = self._issue_euicc_keypair(eid)

        # SM-DP+ signs euiccChallenge + transactionId (serverSignature1)
        dp_payload = transaction_id.encode("utf-8") + euicc_challenge
        server_sig = self.dp_key.sign(dp_payload, ec.ECDSA(hashes.SHA256()))

        # eUICC signs serverChallenge + transactionId (euiccSignature1)
        euicc_payload = transaction_id.encode("utf-8") + server_challenge
        euicc_sig = euicc_key.sign(euicc_payload, ec.ECDSA(hashes.SHA256()))

        # Verify signatures against respective public keys and CI root
        dp_sig_ok = False
        euicc_sig_ok = False
        try:
            self.ci_cert.public_key().verify(
                self.dp_cert.signature,
                self.dp_cert.tbs_certificate_bytes,
                ec.ECDSA(self.dp_cert.signature_hash_algorithm),
            )
            self.dp_cert.public_key().verify(server_sig, dp_payload, ec.ECDSA(hashes.SHA256()))
            dp_sig_ok = True
        except InvalidSignature:
            dp_sig_ok = False

        if ci_pki_valid:
            try:
                self.ci_cert.public_key().verify(
                    euicc_cert.signature,
                    euicc_cert.tbs_certificate_bytes,
                    ec.ECDSA(euicc_cert.signature_hash_algorithm),
                )
                euicc_cert.public_key().verify(euicc_sig, euicc_payload, ec.ECDSA(hashes.SHA256()))
                euicc_sig_ok = True
            except InvalidSignature:
                euicc_sig_ok = False

        return {
            "transaction_id": transaction_id,
            "curve": "NIST P-256 (secp256r1)",
            "ci_root_cn": "eSIMGuard Root CI (P-256)",
            "dp_cert_serial": hex(self.dp_cert.serial_number),
            "euicc_cert_serial": hex(euicc_cert.serial_number),
            "euicc_challenge_hex": euicc_challenge.hex(),
            "server_challenge_hex": server_challenge.hex(),
            "server_signature1_b16_prefix": server_sig.hex()[:32],
            "euicc_signature1_b16_prefix": euicc_sig.hex()[:32],
            "dp_pki_verified": dp_sig_ok,
            "euicc_pki_verified": euicc_sig_ok,
        }

    @staticmethod
    def compute_profile_digest(profile: TcaProfilePackage) -> str:
        """Compute deterministic SHA-256 digest of a TCA v3.1 Profile Package."""
        canonical = json.dumps(profile.model_dump(exclude={"raw_der_hex"}), sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def mint_dpi_trust_token(
        self,
        eid: str,
        iccid: str,
        profile: TcaProfilePackage,
        composite_risk_score: int,
    ) -> DpiTrustCredential:
        """Issue a short-lived ES256 JWT proving clean hardware-anchored eSIM attestation."""
        now = dt.datetime.now(dt.timezone.utc)
        expires = now + dt.timedelta(minutes=15)
        eid_hash = hashlib.sha256(eid.encode("utf-8")).hexdigest()
        profile_digest = self.compute_profile_digest(profile)
        trust_score = max(0, 100 - composite_risk_score)
        iccid_masked = f"{iccid[:6]}******{iccid[-4:]}" if len(iccid) >= 10 else iccid

        claims = {
            "iss": "eSIMGuard-TrustBroker-IN",
            "sub": f"urn:gsma:eid-sha256:{eid_hash[:24]}",
            "aud": "urn:dpi:sovereign-cloud",
            "iat": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "eid_hash": eid_hash,
            "iccid_masked": iccid_masked,
            "tca_version": profile.tca_version,
            "profile_digest_sha256": profile_digest,
            "trust_score": trust_score,
            "assurance_level": "IAL3_HARDWARE_EUID",
        }
        token = jwt.encode(claims, self.trust_broker_key, algorithm="ES256")
        return DpiTrustCredential(
            token_jwt=token,
            eid_hash=eid_hash,
            iccid_masked=iccid_masked,
            profile_digest_sha256=profile_digest,
            trust_score=trust_score,
            assurance_level="IAL3_HARDWARE_EUID",
            issued_at=now.isoformat(),
            expires_at=expires.isoformat(),
        )

    def verify_dpi_trust_token(self, token_jwt: str, min_trust_score: int = 75) -> dict[str, Any]:
        """Verify an ES256 Hardware Trust Token as a downstream Sovereign DPI service."""
        try:
            decoded = jwt.decode(
                token_jwt,
                self.trust_broker_public_pem,
                algorithms=["ES256"],
                audience="urn:dpi:sovereign-cloud",
            )
            score = int(decoded.get("trust_score", 0))
            accepted = score >= min_trust_score
            return {
                "valid_signature": True,
                "accepted": accepted,
                "reason": (
                    f"Hardware-bound eUICC attestation verified (trust_score={score} >= {min_trust_score})."
                    if accepted
                    else f"Signature valid, but trust_score={score} is below policy threshold {min_trust_score}."
                ),
                "claims": decoded,
            }
        except jwt.PyJWTError as exc:
            return {
                "valid_signature": False,
                "accepted": False,
                "reason": f"Token verification failed: {exc}",
                "claims": None,
            }


crypto_authority = Sgp22CryptoAuthority()
