import base64
import io
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.crypto import keywrap, vault
from app.crypto.suites import SUITES
from conftest import make_officer, verified_pelapor

CIPHERS = ["AES-256-GCM", "DES-CBC-HMAC", "RC4-HMAC"]
PDF = b"%PDF-1.7\n" + b"SECRET-EVIDENCE-" * 4000 + os.urandom(50_000)


@pytest.fixture(scope="module")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


def test_download_encrypted_returns_raw_ciphertext(client):
    officer = make_officer(client, "petugas-enc@csirt.local", "Petugas Enc")
    alice, _ = verified_pelapor(client, officer, "alice-enc@example.com", "3201010101010011")
    bob, _ = verified_pelapor(client, officer, "bob-enc@example.com", "3201010101010012")

    rid = client.post("/api/reports", headers=alice, json={
        "category": "perundungan_siber", "title": "Encrypted download",
        "chronology": "Testing raw ciphertext download for the report owner.", "consent": True}).json()["id"]
    r = client.post(f"/api/reports/{rid}/attachments", headers=alice, data={"kind": "dokumen"},
                    files={"file": ("bukti.pdf", PDF, "application/pdf")})
    assert r.status_code == 201, r.text
    att = r.json()["id"]

    s = get_settings()
    con = sqlite3.connect(s.db_path)
    con.row_factory = sqlite3.Row

    for cipher in CIPHERS:
        r = client.get(f"/api/attachments/{att}/download-encrypted", params={"cipher": cipher}, headers=alice)
        assert r.status_code == 200, r.text
        body = r.content

        # Raw ciphertext: byte-identical to what is stored, and not the plaintext.
        stored = (s.storage_dir / vault.CIPHER_DIRS[cipher] / f"{att}_content.bin").read_bytes()
        assert body == stored
        assert body != PDF
        assert b"SECRET-EVIDENCE-" not in body
        assert b"%PDF" not in body[:16]

        assert r.headers["x-cipher"] == cipher
        assert r.headers["content-type"] == "application/octet-stream"
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["content-disposition"].endswith('.enc"')
        assert "wrapped" not in " ".join(r.headers.keys()).lower()

        row = con.execute("SELECT * FROM encrypted_items WHERE ref_id=? AND field='content' AND cipher=?",
                          (att, cipher)).fetchone()
        assert base64.b64decode(r.headers["x-iv"]) == bytes(row["iv"])
        assert base64.b64decode(r.headers["x-tag"]) == bytes(row["tag"])
        assert len(body) == row["cipher_size"]

        # The downloaded bytes are the real ciphertext: the server-side key decrypts them to the original.
        ctx = vault.context(row["owner_id"], "attachment", att, "content")
        aad = vault._aad(ctx, cipher)
        key = keywrap.unwrap(s.master_key, row["wrapped_key"], aad)
        out = io.BytesIO()
        SUITES[cipher].decrypt_stream(key, aad, base64.b64decode(r.headers["x-iv"]),
                                      base64.b64decode(r.headers["x-tag"]), io.BytesIO(body), out)
        assert out.getvalue() == PDF

    # Access control: same 404 as the decrypted download; unauthenticated is 401.
    url = f"/api/attachments/{att}/download-encrypted"
    assert client.get(url, headers=bob).status_code == 404
    assert client.get(url, headers=officer).status_code == 404
    assert client.get(url).status_code == 401
    assert client.get(url, params={"cipher": "ROT13"}, headers=alice).status_code == 422
    assert client.get("/api/attachments/does-not-exist/download-encrypted", headers=alice).status_code == 404

    # Audit trail: successful downloads and denied attempts are both logged.
    actions = [r[0] for r in con.execute(
        "SELECT action FROM audit_logs WHERE target_id=? ORDER BY id", (att,)).fetchall()]
    assert actions.count("attachment.download_encrypted") == len(CIPHERS)
    assert "attachment.access_denied" in actions

    # The existing decrypted download is unaffected.
    r = client.get(f"/api/attachments/{att}/download", headers=alice)
    assert r.status_code == 200 and r.content == PDF
