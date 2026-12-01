"""Signing keys and the application's own Root CA.

* Key pairs and X.509 certificates are produced with the `cryptography` library
  (allowed by the assignment rules).
* Every private key (CA and users) is PEM-serialised and then stored through
  `vault.store_text`, i.e. encrypted three times (AES/DES/RC4) under envelope
  encryption, exactly like the rest of the sensitive data.
* The signing key is a separate RSA key from the RSA-OAEP key in `user_keys`
  (key separation: one key per purpose).
"""

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ..crypto import vault
from ..db import now

KEY_BITS = 3072
CA_ID = "root"
CA_OWNER = "system"
CA_VALID_DAYS = 3650
USER_CERT_DAYS = 730
ORG = "Safe Report"
USER_KEY_FIELD = "signing_private_key"


class SigningKeyError(Exception):
    pass


def _pem_private(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode("ascii")


def _load_private(pem: str):
    return serialization.load_pem_private_key(pem.encode("ascii"), password=None)


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


# --------------------------------------------------------------------------- Root CA

def ensure_ca(db) -> x509.Certificate:
    row = db.execute("SELECT cert_pem FROM signing_ca WHERE id=?", (CA_ID,)).fetchone()
    if row is not None:
        return x509.load_pem_x509_certificate(row["cert_pem"].encode())

    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, f"{ORG} Root CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Document Signing"),
    ])
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + timedelta(days=CA_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    db.execute("INSERT INTO signing_ca (id, cert_pem, fingerprint, created_at) VALUES (?,?,?,?)",
               (CA_ID, cert_pem, fingerprint(cert), now()))
    vault.store_text(db, _pem_private(key), owner_id=CA_OWNER, ref_type="signing_ca", ref_id=CA_ID,
                     field="private_key")
    return cert


def ca_certificate(db) -> x509.Certificate:
    return ensure_ca(db)


def ca_pem(db) -> str:
    ensure_ca(db)
    return db.execute("SELECT cert_pem FROM signing_ca WHERE id=?", (CA_ID,)).fetchone()["cert_pem"]


def _ca_private_key(db):
    pem = vault.read_text(db, "signing_ca", CA_ID, "private_key")
    if not pem:
        raise SigningKeyError("Root CA private key is missing")
    return _load_private(pem)


# --------------------------------------------------------------------------- user keys

def key_row(db, user_id: str):
    return db.execute("SELECT * FROM signing_keys WHERE user_id=?", (user_id,)).fetchone()


def describe(row) -> dict:
    cert = x509.load_pem_x509_certificate(row["cert_pem"].encode())
    return {
        "has_key": True,
        "algorithm": row["algorithm"],
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": row["cert_serial"],
        "fingerprint_sha256": row["fingerprint"],
        "not_before": row["not_before"],
        "not_after": row["not_after"],
        "created_at": row["created_at"],
    }


def status(db, user_id: str) -> dict:
    row = key_row(db, user_id)
    return describe(row) if row else {"has_key": False}


def generate_user_key(db, user_id: str, *, full_name: str, role: str) -> dict:
    if key_row(db, user_id) is not None:
        raise SigningKeyError("Signing key already exists")
    ca_cert = ensure_ca(db)
    ca_key = _ca_private_key(db)

    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, full_name or "Safe Report user"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Reporter" if role == "pelapor" else "Officer"),
        x509.NameAttribute(NameOID.USER_ID, user_id),
    ])
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    end = min(start + timedelta(days=USER_CERT_DAYS), ca_cert.not_valid_after_utc)
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    db.execute(
        """INSERT INTO signing_keys (user_id, algorithm, public_key, cert_pem, cert_serial, fingerprint,
                                     not_before, not_after, created_at) VALUES (?,?,?,?,?,?,?,?,?)""",
        (user_id, f"RSA-{KEY_BITS}", pub_pem, cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
         format(cert.serial_number, "x"), fingerprint(cert),
         cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat(), now()),
    )
    vault.store_text(db, _pem_private(key), owner_id=user_id, ref_type="user", ref_id=user_id, field=USER_KEY_FIELD)
    return describe(key_row(db, user_id))


def load_signer(db, user_id: str):
    """Return (private_key, certificate) for a user, or raise if no key exists."""
    row = key_row(db, user_id)
    if row is None:
        raise SigningKeyError("No signing key yet. Generate one on the My Data page first.")
    pem = vault.read_text(db, "user", user_id, USER_KEY_FIELD)
    if not pem:
        raise SigningKeyError("Signing private key is missing")
    return _load_private(pem), x509.load_pem_x509_certificate(row["cert_pem"].encode())
