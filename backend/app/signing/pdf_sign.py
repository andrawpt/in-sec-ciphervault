"""Embed a CMS signature into a PDF via an *incremental update*, written by hand.

pypdf is used only to READ the existing structure (trailer, catalog, first page,
existing AcroForm). Everything that is written - object serialisation, the new
xref section (classic table or xref stream), trailer, ByteRange, /Contents - is
produced here.

Layout of the result:

    [ original PDF bytes, untouched ]
    \n
    N 0 obj  << /Type /Sig ... /ByteRange [0 a b c] /Contents <hex...> >> endobj
    M 0 obj  << /Type /Annot /Subtype /Widget /FT /Sig /V N 0 R ... >>    endobj
    page / catalog / AcroForm objects re-written with the new references
    xref (table or stream) + trailer with /Prev -> previous xref
    startxref ... %%EOF

ByteRange covers everything except the hex string inside /Contents <...>.
"""

import hashlib
import io
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from pypdf import PdfReader
from pypdf.generic import (ArrayObject, BooleanObject, ByteStringObject, DictionaryObject, FloatObject,
                           IndirectObject, NameObject, NullObject, NumberObject, StreamObject, TextStringObject)

from . import cms

CONTENTS_BYTES = 16384          # reserved space for the DER CMS blob (hex = 2x this)
BYTERANGE_WIDTH = 40            # fixed width so offsets never move after patching
SIG_FLAGS = 3                   # SignaturesExist | AppendOnly


class PDFSignError(ValueError):
    pass


# --------------------------------------------------------------------------- serialisation

_DELIMS = set(b"()<>[]{}/%#")


def pdf_name(name: str) -> bytes:
    raw = name[1:] if name.startswith("/") else name
    out = bytearray(b"/")
    for b in raw.encode("utf-8"):
        out += f"#{b:02X}".encode() if b < 0x21 or b > 0x7E or b in _DELIMS else bytes([b])
    return bytes(out)


def pdf_text(text: str) -> bytes:
    """PDF text string: literal for plain ASCII, UTF-16BE hex with BOM otherwise."""
    if all(0x20 <= ord(c) < 0x7F for c in text):
        esc = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        return f"({esc})".encode("ascii")
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode() + b">"


def pdf_hex(data: bytes) -> bytes:
    return b"<" + data.hex().upper().encode() + b">"


def _number(x) -> bytes:
    if isinstance(x, (bool, BooleanObject)):
        return b"true" if x else b"false"
    if isinstance(x, int):
        return str(int(x)).encode()
    s = f"{float(x):.6f}".rstrip("0").rstrip(".")
    return (s if s not in ("", "-0") else "0").encode()


def serialize(obj) -> bytes:
    """Serialise a pypdf object (as read from the file) back to PDF syntax."""
    if isinstance(obj, IndirectObject):
        return f"{obj.idnum} {obj.generation} R".encode()
    if isinstance(obj, Ref):
        return f"{obj.num} {obj.gen} R".encode()
    if isinstance(obj, StreamObject):
        raise PDFSignError("stream objects cannot be inlined")
    if isinstance(obj, DictionaryObject) or isinstance(obj, dict):
        parts = [b"<<"]
        for k, v in dict.items(obj):
            parts.append(pdf_name(str(k)) + b" " + serialize(v))
        parts.append(b">>")
        return b" ".join(parts)
    if isinstance(obj, (ArrayObject, list)):
        return b"[" + b" ".join(serialize(v) for v in list.__iter__(obj)) + b"]"
    if isinstance(obj, NameObject):
        return pdf_name(str(obj))
    if isinstance(obj, TextStringObject):
        return pdf_hex(obj.get_original_bytes())
    if isinstance(obj, (ByteStringObject, bytes)):
        return pdf_hex(bytes(obj))
    if isinstance(obj, (BooleanObject, bool)):
        return b"true" if obj else b"false"
    if isinstance(obj, NullObject) or obj is None:
        return b"null"
    if isinstance(obj, (NumberObject, FloatObject, int, float)):
        return _number(obj)
    if isinstance(obj, Raw):
        return obj.data
    if isinstance(obj, str):
        return pdf_text(obj)
    raise PDFSignError(f"cannot serialise {type(obj).__name__}")


@dataclass(frozen=True)
class Ref:
    num: int
    gen: int = 0


@dataclass(frozen=True)
class Raw:
    data: bytes


def pdf_date(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("D:%Y%m%d%H%M%S+00'00'")


# --------------------------------------------------------------------------- reading helpers

_STARTXREF = re.compile(rb"startxref\s+(\d+)\s+%%EOF", re.S)


def last_startxref(data: bytes) -> int:
    tail = data[-2048:]
    found = _STARTXREF.findall(tail)
    if not found:
        raise PDFSignError("startxref not found")
    return int(found[-1])


def open_reader(data: bytes) -> PdfReader:
    if not data.startswith(b"%PDF-"):
        raise PDFSignError("Not a PDF file")
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            raise PDFSignError("Encrypted/password-protected PDFs cannot be signed")
        if len(reader.pages) == 0:
            raise PDFSignError("PDF has no pages")
        return reader
    except PDFSignError:
        raise
    except Exception as exc:
        raise PDFSignError(f"PDF cannot be parsed: {exc}") from exc


# --------------------------------------------------------------------------- incremental update

@dataclass
class PreparedUpdate:
    data: bytearray
    contents_start: int      # offset of '<'
    contents_end: int        # offset just after '>'
    byterange_pos: int       # offset of '[' of the ByteRange array
    field_name: str


class _Update:
    def __init__(self, reader: PdfReader, original: bytes):
        self.reader = reader
        self.original = original
        self.size = int(reader.trailer["/Size"])
        self.objects: dict[int, tuple[int, bytes]] = {}   # num -> (gen, body)
        self.next_num = self.size

    def new_ref(self) -> Ref:
        r = Ref(self.next_num)
        self.next_num += 1
        return r

    def put(self, ref: Ref, body: bytes) -> None:
        self.objects[ref.num] = (ref.gen, body)

    def append_to_array(self, holder: dict, key: str, item: Ref) -> None:
        """holder[key] is a (possibly indirect) array: append `item` and schedule the rewrite."""
        raw = dict.get(holder, NameObject(key))
        if isinstance(raw, IndirectObject):
            arr = list(list.__iter__(self.reader.get_object(raw)))
            arr.append(item)
            self.put(Ref(raw.idnum, raw.generation), serialize(arr))
        else:
            arr = list(list.__iter__(raw)) if raw is not None else []
            arr.append(item)
            holder[NameObject(key)] = arr


def prepare(original: bytes, *, signer_name: str, reason: str, location: str, signing_time: datetime,
            contents_bytes: int = CONTENTS_BYTES) -> PreparedUpdate:
    reader = open_reader(original)
    trailer = reader.trailer
    up = _Update(reader, original)
    prev = last_startxref(original)
    uses_xref_stream = not original[prev:prev + 4] == b"xref"

    sig_ref, widget_ref = up.new_ref(), up.new_ref()
    field_name = f"SafeReport-{secrets.token_hex(4)}"

    # 1. signature dictionary with placeholders
    byterange_placeholder = b"[" + b" " * BYTERANGE_WIDTH + b"]"
    contents_placeholder = b"<" + b"0" * (2 * contents_bytes) + b">"
    sig_head = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n/ByteRange "
    )
    sig_mid = b"\n/Contents "
    sig_tail = (
        b"\n/M " + pdf_text(pdf_date(signing_time))
        + b"\n/Name " + pdf_text(signer_name)
        + b"\n/Reason " + pdf_text(reason)
        + b"\n/Location " + pdf_text(location)
        + b"\n/Prop_Build << /App << /Name /SafeReport >> /Filter << /Name /Adobe.PPKLite >> >>\n>>"
    )
    up.put(sig_ref, sig_head + byterange_placeholder + sig_mid + contents_placeholder + sig_tail)

    # 2. invisible signature widget (merged field + annotation) on page 1
    page = reader.pages[0]
    page_ref = page.indirect_reference
    if page_ref is None:
        raise PDFSignError("First page is not an indirect object")
    up.put(widget_ref, serialize({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/F"): NumberObject(132),            # Print | Locked
        NameObject("/T"): Raw(pdf_text(field_name)),
        NameObject("/V"): sig_ref,
        NameObject("/P"): IndirectObject(page_ref.idnum, page_ref.generation, reader),
        NameObject("/Rect"): [NumberObject(0)] * 4,
    }))

    # 3. page /Annots += widget
    page_dict = dict(dict.items(page))
    annots_indirect = isinstance(dict.get(page, NameObject("/Annots")), IndirectObject)
    up.append_to_array(page_dict, "/Annots", widget_ref)
    if not annots_indirect:          # direct/absent array lives inside the page dict -> rewrite page
        up.put(Ref(page_ref.idnum, page_ref.generation), serialize(page_dict))

    # 4. catalog /AcroForm /Fields += widget, /SigFlags 3
    root_ref = trailer.raw_get("/Root")
    catalog = dict(dict.items(reader.get_object(root_ref)))
    acro_raw = catalog.get(NameObject("/AcroForm"))
    if isinstance(acro_raw, IndirectObject):
        acro = dict(dict.items(reader.get_object(acro_raw)))
        up.append_to_array(acro, "/Fields", widget_ref)
        acro[NameObject("/SigFlags")] = NumberObject(SIG_FLAGS)
        up.put(Ref(acro_raw.idnum, acro_raw.generation), serialize(acro))
    else:
        acro = dict(dict.items(acro_raw)) if acro_raw is not None else {}
        up.append_to_array(acro, "/Fields", widget_ref)
        acro[NameObject("/SigFlags")] = NumberObject(SIG_FLAGS)
        catalog[NameObject("/AcroForm")] = acro
        up.put(Ref(root_ref.idnum, root_ref.generation), serialize(catalog))

    # 5. write objects + xref + trailer
    out = bytearray(original)
    if not out.endswith(b"\n"):
        out += b"\n"
    offsets: dict[int, int] = {}
    sig_offset = None
    for num in sorted(up.objects):
        gen, body = up.objects[num]
        offsets[num] = len(out)
        header = f"{num} {gen} obj\n".encode()
        if num == sig_ref.num:
            sig_offset = len(out) + len(header)
        out += header + body + b"\nendobj\n"

    trailer_extra = {NameObject("/Root"): Ref(root_ref.idnum, root_ref.generation)}
    for key in ("/Info", "/ID"):
        val = trailer.raw_get(key) if key in trailer else None
        if val is not None:
            trailer_extra[NameObject(key)] = val

    gens = {num: up.objects[num][0] for num in up.objects}
    if uses_xref_stream:
        _write_xref_stream(out, up, offsets, gens, prev, trailer_extra)
    else:
        _write_xref_table(out, up, offsets, gens, prev, trailer_extra)

    byterange_pos = sig_offset + len(sig_head)
    contents_start = byterange_pos + len(byterange_placeholder) + len(sig_mid)
    contents_end = contents_start + len(contents_placeholder)
    assert out[contents_start:contents_start + 1] == b"<" and out[contents_end - 1:contents_end] == b">"
    return PreparedUpdate(out, contents_start, contents_end, byterange_pos, field_name)


def _subsections(nums: list[int]) -> list[tuple[int, int]]:
    groups, start, prev = [], None, None
    for n in nums:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            groups.append((start, prev - start + 1))
            start = prev = n
    if start is not None:
        groups.append((start, prev - start + 1))
    return groups


def _write_xref_table(out: bytearray, up: _Update, offsets, gens, prev: int, extra: dict) -> None:
    xref_pos = len(out)
    nums = sorted(offsets)
    lines = [b"xref\n"]
    for start, count in _subsections(nums):
        lines.append(f"{start} {count}\n".encode())
        for n in range(start, start + count):
            lines.append(f"{offsets[n]:010d} {gens[n]:05d} n\r\n".encode())
    size = max(up.size, nums[-1] + 1)
    trailer = {NameObject("/Size"): NumberObject(size), **extra, NameObject("/Prev"): NumberObject(prev)}
    out += b"".join(lines) + b"trailer\n" + serialize(trailer) + f"\nstartxref\n{xref_pos}\n%%EOF\n".encode()


def _write_xref_stream(out: bytearray, up: _Update, offsets, gens, prev: int, extra: dict) -> None:
    xref_ref = up.new_ref()
    xref_pos = len(out)
    offsets = {**offsets, xref_ref.num: xref_pos}
    gens = {**gens, xref_ref.num: 0}
    nums = sorted(offsets)
    rows = bytearray()
    for n in nums:     # W [1 4 2]: type 1 (in use), 4-byte offset, 2-byte generation
        rows += b"\x01" + offsets[n].to_bytes(4, "big") + gens[n].to_bytes(2, "big")
    index = []
    for start, count in _subsections(nums):
        index += [NumberObject(start), NumberObject(count)]
    size = max(up.size, nums[-1] + 1)
    d = {
        NameObject("/Type"): NameObject("/XRef"),
        NameObject("/Size"): NumberObject(size),
        NameObject("/Index"): index,
        NameObject("/W"): [NumberObject(1), NumberObject(4), NumberObject(2)],
        **extra,
        NameObject("/Prev"): NumberObject(prev),
        NameObject("/Length"): NumberObject(len(rows)),
    }
    out += f"{xref_ref.num} 0 obj\n".encode() + serialize(d) + b"\nstream\n" + bytes(rows) \
        + b"\nendstream\nendobj\n" + f"startxref\n{xref_pos}\n%%EOF\n".encode()


# --------------------------------------------------------------------------- signing

def byte_range(prepared: PreparedUpdate) -> list[int]:
    total = len(prepared.data)
    return [0, prepared.contents_start, prepared.contents_end, total - prepared.contents_end]


def signed_content(data: bytes, br: list[int]) -> bytes:
    return data[br[0]:br[0] + br[1]] + data[br[2]:br[2] + br[3]]


@dataclass
class SignResult:
    pdf: bytes
    field_name: str
    byte_range: list[int]
    digest: bytes
    cms_der: bytes


def sign_pdf(original: bytes, *, signer_key, signer_cert, ca_cert, signer_name: str,
             reason: str = "I am the author of this document",
             location: str = "Safe Report", signing_time: datetime | None = None) -> SignResult:
    signing_time = signing_time or datetime.now(timezone.utc).replace(microsecond=0)
    prep = prepare(original, signer_name=signer_name, reason=reason, location=location, signing_time=signing_time)

    # Patch /ByteRange first (fixed width, so no offset moves), then hash.
    br = byte_range(prep)
    text = f"0 {br[1]} {br[2]} {br[3]}".encode()
    if len(text) > BYTERANGE_WIDTH:
        raise PDFSignError("ByteRange does not fit")
    prep.data[prep.byterange_pos + 1:prep.byterange_pos + 1 + BYTERANGE_WIDTH] = text.ljust(BYTERANGE_WIDTH)

    digest = hashlib.sha256(signed_content(bytes(prep.data), br)).digest()
    blob = cms.build_signed_data(digest, signer_key, signer_cert, [ca_cert], signing_time)
    hex_blob = blob.hex().upper().encode()
    room = prep.contents_end - prep.contents_start - 2
    if len(hex_blob) > room:
        raise PDFSignError("CMS signature larger than reserved /Contents space")
    prep.data[prep.contents_start + 1:prep.contents_start + 1 + len(hex_blob)] = hex_blob
    return SignResult(bytes(prep.data), prep.field_name, br, digest, blob)
