import hashlib

from fastapi import HTTPException

from ..crypto import vault
from ..db import new_id, now
from ..signing import pdf_sign, pdf_verify, pki
from ..validators import mask_name

SIGNED_FIELD = "signed_content"
MAX_SIGN_MB = 100


def record(db, att_id: str):
    return db.execute("SELECT * FROM pdf_signatures WHERE attachment_id=?", (att_id,)).fetchone()


def summary(db, att, *, for_owner: bool) -> dict:
    if att["mime"] != "application/pdf":
        return {"signable": False, "signed": False}
    row = record(db, att["id"])
    out = {"signable": att["kind"] == "dokumen", "signed": row is not None}
    if row:
        out.update(signed_at=row["signed_at"], last_verified_at=row["last_verified_at"],
                   last_verify_ok=None if row["last_verify_ok"] is None else bool(row["last_verify_ok"]),
                   signed_size=row["signed_size"])
        if for_owner:
            out.update(cert_serial=row["cert_serial"], cert_fingerprint=row["cert_fingerprint"],
                       field_name=row["field_name"])
    return out


def _read_plain(db, att_id: str, field: str) -> bytes:
    path, _ = vault.decrypt_to_tempfile(db, "attachment", att_id, field)
    try:
        return path.read_bytes()
    finally:
        path.unlink(missing_ok=True)


def sign_attachment(db, att, user: dict, *, reason: str, location: str) -> dict:
    if att["mime"] != "application/pdf" or att["kind"] != "dokumen":
        raise HTTPException(415, "Only PDF evidence documents can be signed")
    if att["size"] > MAX_SIGN_MB * 1024 * 1024:
        raise HTTPException(413, f"PDF larger than {MAX_SIGN_MB} MB cannot be signed")
    if record(db, att["id"]) is not None:
        raise HTTPException(409, "This PDF has already been signed")
    try:
        key, cert = pki.load_signer(db, user["id"])
    except pki.SigningKeyError as exc:
        raise HTTPException(409, str(exc)) from exc

    original = _read_plain(db, att["id"], "content")
    name = vault.read_text(db, "user", user["id"], "full_name") or "Safe Report user"
    try:
        res = pdf_sign.sign_pdf(original, signer_key=key, signer_cert=cert, ca_cert=pki.ca_certificate(db),
                                signer_name=name, reason=reason, location=location)
    except pdf_sign.PDFSignError as exc:
        raise HTTPException(422, f"PDF cannot be signed: {exc}") from exc

    # Never store a signature that does not verify.
    check = pdf_verify.verify_with_db(db, res.pdf, expected_owner_id=user["id"])
    if not check["all_valid"]:
        raise HTTPException(500, "Self-verification of the new signature failed")

    vault.store_stream(db, [res.pdf], owner_id=att["owner_id"], ref_type="attachment", ref_id=att["id"],
                       field=SIGNED_FIELD, to_disk=True)
    ts = now()
    db.execute(
        """INSERT INTO pdf_signatures (id, attachment_id, signer_id, cert_serial, cert_fingerprint, field_name,
                                       original_sha256, signed_sha256, signed_size, signed_at,
                                       last_verified_at, last_verify_ok)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (new_id(), att["id"], user["id"], format(cert.serial_number, "x"), pki.fingerprint(cert), res.field_name,
         hashlib.sha256(original).hexdigest(), hashlib.sha256(res.pdf).hexdigest(), len(res.pdf), ts, ts, 1),
    )
    return {"signed": True, "signed_at": ts, "field_name": res.field_name, "byte_range": res.byte_range,
            "signed_size": len(res.pdf), "original_size": len(original), "verification": check}


def verify_stored(db, att) -> dict:
    row = record(db, att["id"])
    if row is None:
        raise HTTPException(404, "This attachment has not been signed")
    data = _read_plain(db, att["id"], SIGNED_FIELD)
    result = pdf_verify.verify_with_db(db, data, expected_owner_id=att["owner_id"])
    result["stored_hash_match"] = hashlib.sha256(data).hexdigest() == row["signed_sha256"]
    result["original_preserved"] = hashlib.sha256(data[:att["size"]]).hexdigest() == row["original_sha256"]
    ok = result["all_valid"] and result["stored_hash_match"] and result["original_preserved"]
    db.execute("UPDATE pdf_signatures SET last_verified_at=?, last_verify_ok=? WHERE id=?", (now(), int(ok), row["id"]))
    result["ok"] = ok
    return result


def read_signed(db, att_id: str) -> bytes:
    return _read_plain(db, att_id, SIGNED_FIELD)


def mask_result(result: dict) -> dict:
    """Officers see the verdict, not the reporter's full name."""
    for s in result.get("signatures", []):
        if s.get("signer") and s["signer"].get("name"):
            s["signer"]["name"] = mask_name(s["signer"]["name"])
    return result
