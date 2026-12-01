"""Tiny hand-built PDFs for tests (classic xref table and PDF 1.5 xref stream)."""


def _objects(text: str, pages: int = 1) -> list[bytes]:
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(pages))
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {pages} >>".encode(),
    ]
    for i in range(pages):
        content = f"BT /F1 18 Tf 72 720 Td ({text} - page {i + 1}) Tj ET".encode()
        font_ref = 3 + 2 * pages
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
                    f"/Resources << /Font << /F1 {font_ref} 0 R >> >> >>".encode())
        objs.append(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objs.append(b"<< /Title (Safe Report test) /Producer (pdf_fixtures) >>")
    return objs


def make_pdf(text: str = "Safe Report evidence", pages: int = 1) -> bytes:
    objs = _objects(text, pages)
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f\r\n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n\r\n".encode()
    out += (f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info {len(objs)} 0 R "
            f"/ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>] >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


def make_pdf_xref_stream(text: str = "Safe Report xref-stream", pages: int = 1) -> bytes:
    objs = _objects(text, pages)
    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_num = len(objs) + 1
    xref_pos = len(out)
    rows = b"\x00\x00\x00\x00\x00\xff\xff"
    for off in offsets + [xref_pos]:
        rows += b"\x01" + off.to_bytes(4, "big") + b"\x00\x00"
    out += (f"{xref_num} 0 obj\n<< /Type /XRef /Size {xref_num + 1} /W [1 4 2] /Root 1 0 R "
            f"/Info {len(objs)} 0 R /Length {len(rows)} >>\nstream\n").encode() + rows + b"\nendstream\nendobj\n"
    out += f"startxref\n{xref_pos}\n%%EOF\n".encode()
    return bytes(out)
