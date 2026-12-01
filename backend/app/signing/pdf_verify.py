"""Verify PDF signatures (adbe.pkcs7.detached) produced by this app - or report why a
foreign/edited PDF fails.

Checks, per signature:
  1. byte_range   - ByteRange is well formed, starts at 0 and the gap is exactly the
                    /Contents hex string (nothing else is hidden outside the hash).
  2. coverage     - ByteRange reaches the end of the file (no bytes added after signing).
  3. digest       - SHA-256 of the covered bytes == messageDigest signed attribute.
  4. signature    - RSA PKCS#1 v1.5 over the DER signed attributes is valid (manual).
  5. cert_binding - ESS signingCertificateV2 hash == hash of the signer certificate.
  6. chain        - signer certificate was issued by THIS app's Root CA (taken from the
                    database, not from the PDF) and was valid at signing time.
  7. owner        - certificate is registered in signing_keys for an existing user
                    (and, if given, equals the expected owner of the attachment).
"""

import hashlib
import hmac
import io
import re
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pypdf import PdfReader
from pypdf.generic import IndirectObject

from . import cms
from .pki import fingerprint

REQUIRED = ("byte_range", "coverage", "digest", "signature", "cert_binding", "chain", "owner")
LABELS = {
    "byte_range": "ByteRange well formed (gap = /Contents only)",
    "coverage": "Signature covers the whole file",
    "digest": "Document hash matches signed messageDigest",
    "signature": "RSA signature over signed attributes is valid",
    "cert_binding": "Signer certificate bound to signature (ESS signingCertificateV2)",
    "chain": "Certificate issued by the Safe Report Root CA",
    "owner": "Certificate belongs to the registered owner",
}


@dataclass
class RawSignature:
    field_name: str | None
    byte_range: list[int]
    contents: bytes
    sub_filter: str | None
    reason: str | None
    m: str | None
    name: str | None


# --------------------------------------------------------------------------- locating signatures

def _walk_fields(reader: PdfReader, fields, out, depth=0):
    if depth > 32:
        return
    for f in list.__iter__(fields):
        node = reader.get_object(f) if isinstance(f, IndirectObject) else f
        if node is None:
            continue
        if node.get("/FT") == "/Sig" and node.get("/V") is not None:
            out.append((node.get("/T"), node["/V"]))
        if "/Kids" in node:
            _walk_fields(reader, node["/Kids"], out, depth + 1)


def _from_reader(data: bytes) -> list[RawSignature]:
    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted:
        raise ValueError("PDF is encrypted")
    acro = reader.trailer["/Root"].get("/AcroForm")
    if acro is None or "/Fields" not in acro:
        return []
    found: list = []
    _walk_fields(reader, acro["/Fields"], found)
    sigs = []
    for name, v in found:
        if "/ByteRange" not in v or "/Contents" not in v:
            continue
        sigs.append(RawSignature(
            field_name=str(name) if name is not None else None,
            byte_range=[int(x) for x in v["/ByteRange"]],
            contents=bytes(v["/Contents"]),
            sub_filter=str(v.get("/SubFilter")) if v.get("/SubFilter") else None,
            reason=str(v.get("/Reason")) if v.get("/Reason") else None,
            m=str(v.get("/M")) if v.get("/M") else None,
            name=str(v.get("/Name")) if v.get("/Name") else None,
        ))
    return sigs


_RAW_BR = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


def _from_raw_scan(data: bytes) -> list[RawSignature]:
    """Fallback when the structure no longer parses (e.g. junk appended after %%EOF)."""
    sigs = []
    for m in _RAW_BR.finditer(data):
        br = [int(x) for x in m.groups()]
        gap = data[br[1]:br[2]]
        contents = b""
        if gap.startswith(b"<") and gap.endswith(b">"):
            try:
                contents = bytes.fromhex(gap[1:-1].decode("ascii"))
            except ValueError:
                pass
        sigs.append(RawSignature(None, br, contents, "/adbe.pkcs7.detached", None, None, None))
    return sigs


def find_signatures(data: bytes) -> tuple[list[RawSignature], str]:
    try:
        return _from_reader(data), "parsed"
    except Exception:
        return _from_raw_scan(data), "raw-scan"


# --------------------------------------------------------------------------- verification

def _check(checks: list, cid: str, ok: bool | None, detail: str = "") -> bool | None:
    checks.append({"id": cid, "label": LABELS[cid], "ok": ok, "detail": detail})
    return ok


def _attr_name(cert: x509.Certificate, oid) -> str | None:
    vals = cert.subject.get_attributes_for_oid(oid)
    return vals[0].value if vals else None


def verify_one(data: bytes, raw: RawSignature, *, ca_cert: x509.Certificate, lookup_key,
               expected_owner_id: str | None = None) -> dict:
    checks: list[dict] = []
    br = raw.byte_range
    info: dict = {"field_name": raw.field_name, "byte_range": br, "sub_filter": raw.sub_filter,
                  "reason": raw.reason, "pdf_signing_time": raw.m, "signer": None}

    # 1. ByteRange shape + gap == "<hex of Contents>"
    shape_ok = (len(br) == 4 and br[0] == 0 and br[1] > 0 and br[2] > br[1] and br[3] >= 0
                and br[2] + br[3] <= len(data))
    gap_ok = False
    if shape_ok:
        gap = data[br[1]:br[2]]
        gap_ok = gap[:1] == b"<" and gap[-1:] == b">" and bool(re.fullmatch(rb"[0-9A-Fa-f]*", gap[1:-1]))
        if gap_ok and raw.contents:
            gap_ok = bytes.fromhex(gap[1:-1].decode()).rstrip(b"\x00") == raw.contents.rstrip(b"\x00")
    _check(checks, "byte_range", shape_ok and gap_ok,
           f"[{' '.join(map(str, br))}]" if shape_ok else "ByteRange is malformed or points outside the file")

    # 2. coverage
    covered_end = br[2] + br[3] if shape_ok else 0
    extra = len(data) - covered_end
    _check(checks, "coverage", shape_ok and extra == 0,
           "ByteRange ends exactly at end of file" if shape_ok and extra == 0
           else f"{extra} byte(s) were added after the signed revision" if shape_ok else "n/a")
    info["covers_whole_file"] = shape_ok and extra == 0
    info["bytes_after_signature"] = extra if shape_ok else None

    # 3..7 need the CMS structure
    try:
        parsed = cms.parse_signed_data(raw.contents)
    except cms.CMSError as exc:
        for cid in ("digest", "signature", "cert_binding", "chain", "owner"):
            _check(checks, cid, False, str(exc) if cid == "digest" else "CMS could not be parsed")
        return _finish(info, checks)

    si = parsed.signers[0]
    signer_cert = next((c for c in parsed.certificates
                        if c.serial_number == si.serial and c.issuer.public_bytes() == si.issuer_der), None)

    # 3. digest
    hname = cms.HASHES.get(si.digest_oid, (None,))[0]
    content = data[br[0]:br[0] + br[1]] + data[br[2]:br[2] + br[3]] if shape_ok else b""
    actual = hashlib.new(hname, content).digest() if hname and shape_ok else b""
    md_nodes = si.attrs.get(cms.OID_MESSAGE_DIGEST)
    signed_md = md_nodes[0].value if md_nodes else None
    if si.signed_attrs_set is None:
        digest_ok = None
        digest_detail = "No signed attributes; digest is checked inside the RSA signature"
    else:
        digest_ok = bool(hname and signed_md and hmac.compare_digest(actual, signed_md))
        digest_detail = (f"{hname}: {actual.hex()[:32]}…" if digest_ok
                         else "Document bytes changed after signing" if hname else "Unsupported hash algorithm")
    _check(checks, "digest", digest_ok, digest_detail)

    # 4. RSA signature (manual PKCS#1 v1.5)
    if signer_cert is None:
        sig_ok, sig_detail = False, "Signer certificate not found in CMS"
    elif not isinstance(signer_cert.public_key(), rsa.RSAPublicKey) or si.signature_oid not in cms.RSA_SIG_OIDS:
        sig_ok, sig_detail = False, f"Unsupported signature algorithm {si.signature_oid}"
    else:
        message = si.signed_attrs_set if si.signed_attrs_set is not None else content
        sig_ok = cms.rsa_pkcs1v15_verify(signer_cert.public_key(), si.signature, message, si.digest_oid)
        sig_detail = (f"RSA-{signer_cert.public_key().key_size}, PKCS#1 v1.5" if sig_ok
                      else "Signature does not match the signer's public key")
    _check(checks, "signature", sig_ok, sig_detail)
    if si.signed_attrs_set is None and sig_ok:
        checks[-2]["ok"] = True

    # 5. ESS signingCertificateV2
    ess = si.attrs.get(cms.OID_SIGNING_CERT_V2)
    if signer_cert is None:
        _check(checks, "cert_binding", False, "No signer certificate")
    elif not ess:
        _check(checks, "cert_binding", None, "Attribute absent (optional for adbe.pkcs7.detached)")
    else:
        try:
            first = ess[0].children()[0].children()[0].children()
            h_node = first[1] if first[0].tag == 0x30 else first[0]
            h_alg = first[0].children()[0].as_oid() if first[0].tag == 0x30 else cms.SHA256_OID
            want = hashlib.new(cms.HASHES[h_alg][0], cms.cert_der(signer_cert)).digest()
            _check(checks, "cert_binding", hmac.compare_digest(h_node.value, want),
                   "Certificate hash matches" if h_node.value == want else "Certificate was substituted")
        except Exception:
            _check(checks, "cert_binding", False, "Malformed signingCertificateV2")

    # 6. chain to OUR Root CA
    signing_time = None
    st = si.attrs.get(cms.OID_SIGNING_TIME)
    if st:
        try:
            signing_time = st[0].as_time()
        except Exception:
            signing_time = None
    info["signing_time"] = signing_time.isoformat() if signing_time else None
    if signer_cert is None:
        _check(checks, "chain", False, "No signer certificate")
    else:
        try:
            signer_cert.verify_directly_issued_by(ca_cert)
            when = signing_time or datetime.now(tz=signer_cert.not_valid_before_utc.tzinfo)
            in_validity = signer_cert.not_valid_before_utc <= when <= signer_cert.not_valid_after_utc
            _check(checks, "chain", in_validity,
                   "Issued by Safe Report Root CA" if in_validity else "Certificate was not valid at signing time")
        except Exception:   # issuer mismatch (ValueError) or bad CA signature (InvalidSignature)
            _check(checks, "chain", False, "Not issued by the Safe Report Root CA")

    # 7. owner in DB
    if signer_cert is not None:
        fp = fingerprint(signer_cert)
        uid = _attr_name(signer_cert, NameOID.USER_ID)
        info["signer"] = {"name": _attr_name(signer_cert, NameOID.COMMON_NAME), "user_id": uid,
                          "serial": format(signer_cert.serial_number, "x"), "fingerprint_sha256": fp,
                          "issuer": signer_cert.issuer.rfc4514_string()}
        row = lookup_key(fp)
        if row is None:
            _check(checks, "owner", False, "Certificate is not registered for any Safe Report user")
        elif uid and row["user_id"] != uid:
            _check(checks, "owner", False, "Certificate subject does not match the registered key owner")
        elif expected_owner_id and row["user_id"] != expected_owner_id:
            _check(checks, "owner", False, "Signed by a different user than the attachment owner")
        else:
            _check(checks, "owner", True, "Registered signing key of this user")
    else:
        _check(checks, "owner", False, "No signer certificate")
    return _finish(info, checks)


def _finish(info: dict, checks: list[dict]) -> dict:
    by_id = {c["id"]: c["ok"] for c in checks}
    crypto_ok = all(by_id.get(k) is not False for k in ("byte_range", "digest", "signature", "cert_binding"))
    trust_ok = by_id.get("chain") is True and by_id.get("owner") is True
    valid = all(by_id.get(k) is not False for k in REQUIRED) and trust_ok and by_id.get("signature") is True
    if valid:
        status = "valid"
    elif crypto_ok and by_id.get("signature") and by_id.get("coverage") is False:
        status = "modified_after_signing"
    elif crypto_ok and by_id.get("signature"):
        status = "untrusted"
    else:
        status = "invalid"
    return {**info, "checks": checks, "valid": valid, "status": status}


def verify_pdf(data: bytes, *, ca_cert: x509.Certificate, lookup_key, expected_owner_id: str | None = None) -> dict:
    sigs, mode = find_signatures(data)
    results = [verify_one(data, s, ca_cert=ca_cert, lookup_key=lookup_key, expected_owner_id=expected_owner_id)
               for s in sigs]
    return {
        "file_size": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "structure": mode,
        "signature_count": len(results),
        "signatures": results,
        "all_valid": bool(results) and all(r["valid"] for r in results),
    }


def verify_with_db(db, data: bytes, expected_owner_id: str | None = None) -> dict:
    from . import pki
    ca = pki.ca_certificate(db)

    def lookup(fp: str):
        return db.execute("SELECT user_id FROM signing_keys WHERE fingerprint=?", (fp,)).fetchone()

    return verify_pdf(data, ca_cert=ca, lookup_key=lookup, expected_owner_id=expected_owner_id)
