import hashlib
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .. import audit
from ..crypto import vault
from ..db import get_db
from ..security import get_current_user, require_pelapor, require_petugas
from ..services import reports as svc
from ..services import signatures as sigsvc
from ..signing import pdf_verify, pki
from .attachments import _owned

router = APIRouter(tags=["signatures"])

MAX_VERIFY_MB = 50


# --------------------------------------------------------------------------- key management

@router.get("/api/signing/key")
def key_status(user=Depends(require_pelapor), db=Depends(get_db)):
    return pki.status(db, user["id"])


@router.post("/api/signing/key", status_code=201)
def generate_key(user=Depends(require_pelapor), db=Depends(get_db)):
    if pki.key_row(db, user["id"]) is not None:
        raise HTTPException(409, "Signing key already exists")
    name = vault.read_text(db, "user", user["id"], "full_name") or ""
    info = pki.generate_user_key(db, user["id"], full_name=name, role=user["role"])
    audit.log(db, user, "signing.key_generated", "user", user["id"], f"serial={info['serial']}")
    db.commit()
    return info


@router.get("/api/signing/ca.pem")
def ca_certificate(db=Depends(get_db)):
    pem = pki.ca_pem(db)
    db.commit()
    return Response(pem, media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="safe-report-root-ca.pem"'})


# --------------------------------------------------------------------------- owner: sign / verify / download

class SignIn(BaseModel):
    reason: str = Field("I am the author of this document", min_length=3, max_length=200)
    location: str = Field("Safe Report", min_length=2, max_length=100)


@router.post("/api/attachments/{att_id}/sign", status_code=201)
def sign(att_id: str, body: SignIn | None = None, user=Depends(require_pelapor), db=Depends(get_db)):
    body = body or SignIn()
    att = _owned(db, att_id, user)
    result = sigsvc.sign_attachment(db, att, user, reason=body.reason.strip(), location=body.location.strip())
    if att["report_id"]:
        report = svc.get_report_row(db, att["report_id"], owner_id=user["id"])
        no = svc.attachment_no(db, att)
        svc.add_event(db, report, user, type_="note",
                      note=f"Reporter digitally signed attachment {no} (PDF, RSA-{pki.KEY_BITS}/SHA-256).")
    audit.log(db, user, "attachment.sign", "attachment", att_id, f"field={result['field_name']}")
    db.commit()
    return result


@router.get("/api/attachments/{att_id}/signature/verify")
def verify_signed(att_id: str, user=Depends(require_pelapor), db=Depends(get_db)):
    att = _owned(db, att_id, user)
    result = sigsvc.verify_stored(db, att)
    audit.log(db, user, "attachment.signature_verify", "attachment", att_id, f"ok={result['ok']}")
    db.commit()
    return result


@router.get("/api/attachments/{att_id}/signed")
def download_signed(att_id: str, user=Depends(require_pelapor), db=Depends(get_db)):
    _owned(db, att_id, user)
    if sigsvc.record(db, att_id) is None:
        raise HTTPException(404, "This attachment has not been signed")
    data = sigsvc.read_signed(db, att_id)
    name = vault.read_text(db, "attachment", att_id, "filename") or f"attachment-{att_id[:8]}.pdf"
    signed_name = f"{Path(name).stem}-signed.pdf"
    audit.log(db, user, "attachment.download_signed", "attachment", att_id)
    db.commit()
    return Response(data, media_type="application/pdf", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(signed_name)}",
        "Cache-Control": "no-store", "X-Integrity": "verified"})


# --------------------------------------------------------------------------- verify any uploaded PDF

@router.post("/api/signatures/verify")
def verify_upload(file: UploadFile = File(...), user=Depends(get_current_user), db=Depends(get_db)):
    limit = MAX_VERIFY_MB * 1024 * 1024
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"Maximum size for verification is {MAX_VERIFY_MB} MB")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "File is not a PDF")
    result = pdf_verify.verify_with_db(db, data)
    if user["role"] == "petugas":
        sigsvc.mask_result(result)
    audit.log(db, user, "signature.verify_upload", "file", hashlib.sha256(data).hexdigest()[:16],
              f"signatures={result['signature_count']} all_valid={result['all_valid']}")
    db.commit()
    return result


# --------------------------------------------------------------------------- officer view

@router.get("/api/officer/attachments/{att_id}/signature/verify")
def officer_verify(att_id: str, user=Depends(require_petugas), db=Depends(get_db)):
    att = db.execute("SELECT * FROM attachments WHERE id=?", (att_id,)).fetchone()
    if att is None or att["report_id"] is None or sigsvc.record(db, att_id) is None:
        raise HTTPException(404, "Signed attachment not found")
    result = sigsvc.mask_result(sigsvc.verify_stored(db, att))
    audit.log(db, user, "officer.signature_verify", "attachment", att_id, f"ok={result['ok']}")
    db.commit()
    return result
