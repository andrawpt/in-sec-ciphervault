import base64
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

from .. import audit
from ..crypto import vault
from ..db import get_db
from ..security import get_current_user, require_pelapor
from ..services import access, email_share
from ..services import reports as svc
from .common import cipher_query

router = APIRouter(prefix="/api/attachments", tags=["attachments"])


def _owned(db, att_id: str, user: dict):
    row = db.execute("SELECT * FROM attachments WHERE id=?", (att_id,)).fetchone()
    if row is None or row["owner_id"] != user["id"]:
        if row is not None:
            audit.log(db, user, "attachment.access_denied", "attachment", att_id)
            db.commit()
        raise HTTPException(404, "Attachment not found")
    return row


@router.get("/{att_id}/download")
def download(att_id: str, cipher: str = Depends(cipher_query), user=Depends(get_current_user), db=Depends(get_db)):
    row = _owned(db, att_id, user)
    filename = vault.read_text(db, "attachment", att_id, "filename", cipher) or f"attachment-{att_id[:8]}"
    path, ms = vault.decrypt_to_tempfile(db, "attachment", att_id, "content", cipher)
    audit.log(db, user, "attachment.download", "attachment", att_id, f"cipher={cipher}")
    db.commit()
    return FileResponse(
        path, media_type=row["mime"], filename=filename,
        headers={"X-Cipher": cipher, "X-Integrity": "verified", "X-Decrypt-Ms": f"{ms:.3f}",
                 "Cache-Control": "no-store"},
        background=BackgroundTask(path.unlink, missing_ok=True),
    )


@router.get("/{att_id}/download-encrypted")
def download_encrypted(att_id: str, cipher: str = Depends(cipher_query), user=Depends(get_current_user),
                       db=Depends(get_db)):
    """Owner-only download of the raw stored ciphertext (no decryption, no new key)."""
    _owned(db, att_id, user)
    raw = vault.raw_ciphertext(db, "attachment", att_id, "content", cipher)
    if raw is None or raw["path"] is None or not raw["path"].is_file():
        raise HTTPException(404, "Ciphertext not found")
    filename = vault.read_text(db, "attachment", att_id, "filename") or f"attachment-{att_id[:8]}"
    suffix = vault.CIPHER_DIRS[cipher]
    audit.log(db, user, "attachment.download_encrypted", "attachment", att_id, f"cipher={cipher}")
    db.commit()
    return FileResponse(
        raw["path"], media_type="application/octet-stream", filename=f"{filename}.{suffix}.enc",
        headers={"X-Cipher": cipher, "X-IV": base64.b64encode(raw["iv"]).decode(),
                 "X-Tag": base64.b64encode(raw["tag"]).decode(), "Cache-Control": "no-store"},
    )


@router.get("/{att_id}/verify")
def verify(att_id: str, user=Depends(get_current_user), db=Depends(get_db)):
    _owned(db, att_id, user)
    results = vault.verify_all(db, "attachment", att_id, "content")
    audit.log(db, user, "attachment.verify", "attachment", att_id)
    db.commit()
    return {"all_ok": all(r["ok"] for r in results), "results": results}


class AccessIn(BaseModel):
    action: Literal["grant", "deny", "revoke"]


_ACTION_TEXT = {
    "grant": "Reporter permitted officers to view attachment {no} ({kind}).",
    "deny": "Reporter denied access request to attachment {no} ({kind}).",
    "revoke": "Reporter revoked officer permission for attachment {no} ({kind}).",
}


@router.put("/{att_id}/access")
def set_access(att_id: str, body: AccessIn, user=Depends(require_pelapor), db=Depends(get_db)):
    att = _owned(db, att_id, user)
    if att["kind"] == "ktp" or att["report_id"] is None:
        raise HTTPException(400, "ID card scan cannot be shared with officers")
    report = svc.get_report_row(db, att["report_id"], owner_id=user["id"])
    if report["status"] in access.CLOSED and body.action == "grant":
        raise HTTPException(409, "Report is closed")
    current = access.status_of(db, att_id)
    grant_row = access.get_grant(db, att_id)
    delivery = None
    if body.action == "grant":
        if current == "granted":
            raise HTTPException(409, "This file is already permitted")
        access.set_grant(db, att, "granted", source="request" if current == "requested" else "owner")
        if grant_row and grant_row["requested_by"]:
            delivery = email_share.create_and_email_share_key(db, att=att, recipient_id=grant_row["requested_by"])
            audit.log(db, user, "attachment.share_key_emailed", "attachment", att_id, f"mode={delivery['delivery_mode']}")
    elif body.action == "deny":
        if current != "requested":
            raise HTTPException(409, "No pending access request found")
        access.set_grant(db, att, "denied", source="request")
        email_share.revoke_share_key(db, att_id)
    else:
        if current != "granted":
            raise HTTPException(409, "This file is not currently permitted")
        access.set_grant(db, att, "revoked", source="owner")
        email_share.revoke_share_key(db, att_id)
    no = svc.attachment_no(db, att)
    svc.add_event(db, report, user, type_="note", note=_ACTION_TEXT[body.action].format(no=no, kind=att["kind"]))
    audit.log(db, user, f"attachment.access_{body.action}", "attachment", att_id)
    db.commit()
    res = {"status": access.status_of(db, att_id)}
    if delivery:
        res["email_delivery"] = {
            "recipient_email": delivery["recipient_email"],
            "delivery_mode": delivery["delivery_mode"],
        }
    return res
