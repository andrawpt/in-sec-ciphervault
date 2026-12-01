"""Assignment 3: PDF digital signatures (manual DER/CMS + incremental update)."""

import io
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from pypdf import PdfReader

from app.signing import cms, der, pdf_sign, pdf_verify
from conftest import make_officer, verified_pelapor
from pdf_fixtures import make_pdf, make_pdf_xref_stream


# --------------------------------------------------------------------------- DER unit tests

@pytest.mark.parametrize("value,expected", [
    (0, "020100"), (127, "02017f"), (128, "02020080"), (256, "02020100"), (-1, "0201ff"), (-129, "0202ff7f"),
])
def test_der_integer(value, expected):
    assert der.integer(value).hex() == expected
    assert der.parse(der.integer(value)).as_int() == value


def test_der_oid_and_length():
    assert der.oid("1.2.840.113549.1.7.2").hex() == "06092a864886f70d010702"
    assert der.oid("2.16.840.1.101.3.4.2.1").hex() == "0609608648016503040201"
    assert der.parse(der.oid("1.2.840.113549.1.9.16.2.47")).as_oid() == "1.2.840.113549.1.9.16.2.47"
    assert der.encode_length(127) == b"\x7f"
    assert der.encode_length(128) == b"\x81\x80"
    assert der.encode_length(300) == b"\x82\x01\x2c"


def test_der_set_of_is_sorted():
    assert der.set_of(b"\x02\x01\x05", b"\x02\x01\x01") == bytes.fromhex("3106020101020105")


# --------------------------------------------------------------------------- crypto fixtures

def _ca(cn="Test Root CA"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _user(ca_key, ca_cert, uid="user-1", cn="Budi Santoso"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                                     x509.NameAttribute(NameOID.USER_ID, uid)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + timedelta(days=30)).sign(ca_key, hashes.SHA256()))
    return key, cert


@pytest.fixture(scope="module")
def pki_env():
    ca_key, ca_cert = _ca()
    key, cert = _user(ca_key, ca_cert)
    fp = pdf_verify.fingerprint(cert)
    lookup = lambda f: {"user_id": "user-1"} if f == fp else None   # noqa: E731
    return {"ca_key": ca_key, "ca": ca_cert, "key": key, "cert": cert, "lookup": lookup}


def _sign(env, pdf, **kw):
    return pdf_sign.sign_pdf(pdf, signer_key=kw.get("key", env["key"]), signer_cert=kw.get("cert", env["cert"]),
                             ca_cert=env["ca"], signer_name="Budi Santoso")


def _verify(env, data, **kw):
    return pdf_verify.verify_pdf(data, ca_cert=kw.get("ca", env["ca"]), lookup_key=env["lookup"],
                                 expected_owner_id=kw.get("owner"))


def _failed(result):
    return {c["id"] for c in result["signatures"][0]["checks"] if c["ok"] is False}


# --------------------------------------------------------------------------- module tests

@pytest.mark.parametrize("maker", [make_pdf, make_pdf_xref_stream])
def test_valid_signature_and_incremental_update(pki_env, maker):
    original = maker(pages=2)
    res = _sign(pki_env, original)
    # incremental update: original bytes are an exact prefix
    assert res.pdf[:len(original)] == original
    # ByteRange covers everything except /Contents
    br = res.byte_range
    assert br[0] == 0 and br[2] + br[3] == len(res.pdf)
    assert res.pdf[br[1]:br[1] + 1] == b"<" and res.pdf[br[2] - 1:br[2]] == b">"
    # still a structurally valid PDF with the same pages and a /Sig field
    reader = PdfReader(io.BytesIO(res.pdf))
    assert len(reader.pages) == 2
    assert reader.trailer["/Root"]["/AcroForm"]["/SigFlags"] == 3
    out = _verify(pki_env, res.pdf, owner="user-1")
    assert out["all_valid"], out
    sig = out["signatures"][0]
    assert sig["status"] == "valid" and sig["covers_whole_file"]
    assert sig["signer"]["name"] == "Budi Santoso"


def test_manual_rsa_verify_matches_library(pki_env):
    res = _sign(pki_env, make_pdf())
    si = cms.parse_signed_data(res.cms_der).signers[0]
    pub = pki_env["cert"].public_key()
    pub.verify(si.signature, si.signed_attrs_set, padding.PKCS1v15(), hashes.SHA256())   # library agrees
    assert cms.rsa_pkcs1v15_verify(pub, si.signature, si.signed_attrs_set, cms.SHA256_OID)
    assert not cms.rsa_pkcs1v15_verify(pub, si.signature, si.signed_attrs_set + b"x", cms.SHA256_OID)
    flipped = bytes([si.signature[0] ^ 1]) + si.signature[1:]
    assert not cms.rsa_pkcs1v15_verify(pub, flipped, si.signed_attrs_set, cms.SHA256_OID)


def test_modified_content_is_detected(pki_env):
    original = make_pdf("Original chronology")
    res = _sign(pki_env, original)
    tampered = bytearray(res.pdf)
    i = tampered.find(b"Original")
    tampered[i:i + 8] = b"Modified"
    out = _verify(pki_env, bytes(tampered))
    assert not out["all_valid"]
    assert out["signatures"][0]["status"] == "invalid"
    assert "digest" in _failed(out)


def test_data_appended_after_signing_is_detected(pki_env):
    res = _sign(pki_env, make_pdf())
    for extra in (b"\n% appended comment\n", b"\n99 0 obj\n<< /Evil true >>\nendobj\n"):
        out = _verify(pki_env, res.pdf + extra)
        sig = out["signatures"][0]
        assert not out["all_valid"]
        assert sig["status"] == "modified_after_signing"
        assert _failed(out) == {"coverage"}
        assert sig["bytes_after_signature"] == len(extra)


def test_tampered_byterange_is_detected(pki_env):
    res = _sign(pki_env, make_pdf())
    br = res.byte_range
    old = f"0 {br[1]} {br[2]} {br[3]}".encode()
    new = f"0 {br[1]} {br[2]} {br[3] - 10}".encode().ljust(len(old))
    out = _verify(pki_env, res.pdf.replace(old, new, 1))
    assert not out["all_valid"]
    assert {"coverage", "digest"} <= _failed(out)


def test_wrong_key_is_detected(pki_env):
    # signed with a private key that does not belong to the certificate
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    res = _sign(pki_env, make_pdf(), key=other_key)
    out = _verify(pki_env, res.pdf)
    assert not out["all_valid"]
    assert _failed(out) == {"signature"}


def test_foreign_ca_is_rejected(pki_env):
    rogue_key, rogue_ca = _ca("Rogue CA")
    key, cert = _user(rogue_key, rogue_ca)          # same CN/UID, different issuer
    res = pdf_sign.sign_pdf(make_pdf(), signer_key=key, signer_cert=cert, ca_cert=rogue_ca, signer_name="Budi")
    out = _verify(pki_env, res.pdf)
    assert not out["all_valid"]
    assert {"chain", "owner"} <= _failed(out)
    assert out["signatures"][0]["status"] == "untrusted"


def test_wrong_owner_is_rejected(pki_env):
    res = _sign(pki_env, make_pdf())
    out = _verify(pki_env, res.pdf, owner="someone-else")
    assert _failed(out) == {"owner"}


def test_unsigned_and_invalid_inputs(pki_env):
    assert _verify(pki_env, make_pdf())["signature_count"] == 0
    with pytest.raises(pdf_sign.PDFSignError):
        _sign(pki_env, b"%PDF-1.7\n" + b"\x00" * 100)
    with pytest.raises(pdf_sign.PDFSignError):
        _sign(pki_env, b"not a pdf")


def test_interop_pyhanko(pki_env):
    """Independent validator (optional dev dependency)."""
    pytest.importorskip("pyhanko")
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    res = _sign(pki_env, make_pdf_xref_stream())
    from pyhanko_certvalidator import ValidationContext
    from asn1crypto import x509 as a1
    from cryptography.hazmat.primitives.serialization import Encoding
    vc = ValidationContext(trust_roots=[a1.Certificate.load(pki_env["ca"].public_bytes(Encoding.DER))])
    status = validate_pdf_signature(PdfFileReader(io.BytesIO(res.pdf)).embedded_signatures[0], vc)
    assert status.intact and status.valid
    assert status.coverage.name == "ENTIRE_FILE"


# --------------------------------------------------------------------------- API tests

@pytest.fixture(scope="module")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


def _report(client, h):
    r = client.post("/api/reports", headers=h, json={
        "category": "perundungan", "title": "Signed evidence", "consent": True,
        "chronology": "Evidence document that will be digitally signed by the reporter."})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_api_sign_verify_download(client):
    officer = make_officer(client, "sig-officer@csirt.local", "Sig Officer")
    alice, alice_id = verified_pelapor(client, officer, "sig-alice@example.com", "3201010101019001",
                                       name="Alice Wijaya")
    bob, _ = verified_pelapor(client, officer, "sig-bob@example.com", "3201010101019002", name="Bob Hartono")
    rid = _report(client, alice)
    pdf = make_pdf("Alice evidence")
    att = client.post(f"/api/reports/{rid}/attachments", headers=alice, data={"kind": "dokumen", "share": "true"},
                      files={"file": ("bukti.pdf", pdf, "application/pdf")}).json()["id"]

    # no key yet
    assert client.get("/api/signing/key", headers=alice).json() == {"has_key": False}
    assert client.post(f"/api/attachments/{att}/sign", headers=alice).status_code == 409

    r = client.post("/api/signing/key", headers=alice)
    assert r.status_code == 201, r.text
    key = r.json()
    assert key["algorithm"] == "RSA-3072" and "Safe Report Root CA" in key["issuer"]
    assert alice_id in key["subject"]
    assert client.post("/api/signing/key", headers=alice).status_code == 409

    # separate from the RSA-OAEP key; private key stored through the vault (3 ciphers)
    from app.db import connect
    db = connect()
    rows = db.execute("SELECT cipher FROM encrypted_items WHERE ref_id=? AND field='signing_private_key'",
                      (alice_id,)).fetchall()
    assert {r["cipher"] for r in rows} == {"AES-256-GCM", "DES-CBC-HMAC", "RC4-HMAC"}
    oaep = db.execute("SELECT public_key FROM user_keys WHERE user_id=?", (alice_id,)).fetchone()["public_key"]
    sign_pub = db.execute("SELECT public_key FROM signing_keys WHERE user_id=?", (alice_id,)).fetchone()["public_key"]
    assert oaep != sign_pub

    r = client.post(f"/api/attachments/{att}/sign", headers=alice, json={"reason": "Saya penulis dokumen ini"})
    assert r.status_code == 201, r.text
    assert r.json()["verification"]["all_valid"]
    assert client.post(f"/api/attachments/{att}/sign", headers=alice).status_code == 409

    # signed version is stored encrypted (3 ciphers, on disk) and original is untouched
    rows = db.execute("SELECT cipher, path FROM encrypted_items WHERE ref_id=? AND field='signed_content'",
                      (att,)).fetchall()
    assert len(rows) == 3 and all(r["path"] for r in rows)
    assert client.get(f"/api/attachments/{att}/download", headers=alice).content == pdf

    v = client.get(f"/api/attachments/{att}/signature/verify", headers=alice).json()
    assert v["ok"] and v["original_preserved"] and v["stored_hash_match"]

    signed = client.get(f"/api/attachments/{att}/signed", headers=alice)
    assert signed.status_code == 200 and signed.content.startswith(pdf)
    assert "bukti-signed.pdf" in signed.headers["content-disposition"]

    # upload-verify: valid, then tampered, then appended
    up = client.post("/api/signatures/verify", headers=bob, files={"file": ("x.pdf", signed.content, "application/pdf")})
    assert up.json()["all_valid"] and up.json()["signatures"][0]["signer"]["name"] == "Alice Wijaya"
    bad = signed.content.replace(b"Alice evidence", b"Alice EVIDENCE")
    up = client.post("/api/signatures/verify", headers=bob, files={"file": ("x.pdf", bad, "application/pdf")}).json()
    assert not up["all_valid"] and up["signatures"][0]["status"] == "invalid"
    up = client.post("/api/signatures/verify", headers=officer,
                     files={"file": ("x.pdf", signed.content + b"\n%x\n", "application/pdf")}).json()
    assert up["signatures"][0]["status"] == "modified_after_signing"
    assert up["signatures"][0]["signer"]["name"] == "A**** W*****"       # masked for officers

    # officer sees status, can verify (masked) but cannot sign or download
    case = client.get(f"/api/officer/reports/{rid}", headers=officer).json()
    assert case["attachments"][0]["signature"]["signed"] is True
    assert "cert_serial" not in case["attachments"][0]["signature"]
    ov = client.get(f"/api/officer/attachments/{att}/signature/verify", headers=officer).json()
    assert ov["ok"] and ov["signatures"][0]["signer"]["name"] == "A**** W*****"
    assert client.get(f"/api/attachments/{att}/signed", headers=officer).status_code == 403
    assert client.post(f"/api/attachments/{att}/sign", headers=officer).status_code == 403

    # other reporters: 404, unauthenticated: 401
    assert client.get(f"/api/attachments/{att}/signed", headers=bob).status_code == 404
    assert client.get(f"/api/attachments/{att}/signature/verify", headers=bob).status_code == 404
    assert client.post(f"/api/attachments/{att}/sign", headers=bob).status_code == 404
    assert client.post("/api/signatures/verify", files={"file": ("x.pdf", pdf, "application/pdf")}).status_code == 401

    # Bob signs his own copy of Alice's PDF -> valid for Bob, but not as "Alice's" attachment
    client.post("/api/signing/key", headers=bob)
    rid_b = _report(client, bob)
    att_b = client.post(f"/api/reports/{rid_b}/attachments", headers=bob, data={"kind": "dokumen"},
                        files={"file": ("copy.pdf", pdf, "application/pdf")}).json()["id"]
    assert client.post(f"/api/attachments/{att_b}/sign", headers=bob).status_code == 201

    # non-PDF cannot be signed
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 100
    att_png = client.post(f"/api/reports/{rid}/attachments", headers=alice, data={"kind": "dokumen"},
                          files={"file": ("x.png", png, "image/png")}).json()["id"]
    assert client.post(f"/api/attachments/{att_png}/sign", headers=alice).status_code == 415
    assert client.post("/api/signatures/verify", headers=alice,
                       files={"file": ("x.png", png, "image/png")}).status_code == 415

    # audit trail
    actions = {a["action"] for a in client.get("/api/officer/audit", headers=officer).json()}
    assert {"signing.key_generated", "attachment.sign", "attachment.signature_verify",
            "attachment.download_signed", "signature.verify_upload", "officer.signature_verify"} <= actions

    # CA certificate is public
    ca = client.get("/api/signing/ca.pem")
    assert ca.status_code == 200 and b"BEGIN CERTIFICATE" in ca.content


def test_tampered_storage_is_detected(client):
    """Changing the encrypted signed file on disk must fail closed (vault integrity)."""
    officer = make_officer(client, "sig-officer2@csirt.local", "Sig Officer 2")
    h, _ = verified_pelapor(client, officer, "sig-carol@example.com", "3201010101019003", name="Carol")
    client.post("/api/signing/key", headers=h)
    rid = _report(client, h)
    att = client.post(f"/api/reports/{rid}/attachments", headers=h, data={"kind": "dokumen"},
                      files={"file": ("c.pdf", make_pdf("Carol"), "application/pdf")}).json()["id"]
    assert client.post(f"/api/attachments/{att}/sign", headers=h).status_code == 201
    from app.config import get_settings
    from app.db import connect
    row = connect().execute("SELECT path FROM encrypted_items WHERE ref_id=? AND field='signed_content' "
                            "AND cipher='AES-256-GCM'", (att,)).fetchone()
    p = get_settings().storage_dir / row["path"]
    blob = bytearray(p.read_bytes())
    blob[50] ^= 0xFF
    p.write_bytes(bytes(blob))
    assert client.get(f"/api/attachments/{att}/signature/verify", headers=h).status_code == 500
