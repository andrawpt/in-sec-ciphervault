"""Minimal ASN.1 DER encoder/decoder, written by hand (no asn1 library).

Only the types needed for CMS SignedData (RFC 5652) are covered.
Every TLV is built as: tag byte | length octets | value.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

# Universal tags
INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL_TAG = 0x05
OID_TAG = 0x06
UTF8_STRING = 0x0C
PRINTABLE_STRING = 0x13
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18
SEQUENCE_TAG = 0x30
SET_TAG = 0x31


class DERError(ValueError):
    pass


# --------------------------------------------------------------------------- encode

def encode_length(n: int) -> bytes:
    """Short form for < 128, otherwise long form 0x80|k followed by k big-endian bytes."""
    if n < 0:
        raise DERError("negative length")
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + encode_length(len(value)) + value


def integer(n: int) -> bytes:
    """Two's complement, minimal length; a leading 0x00 is added when the high bit is set."""
    if n == 0:
        body = b"\x00"
    elif n > 0:
        body = n.to_bytes((n.bit_length() + 8) // 8, "big")
    else:
        body = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return tlv(INTEGER, body)


def octet_string(data: bytes) -> bytes:
    return tlv(OCTET_STRING, data)


def null() -> bytes:
    return b"\x05\x00"


def oid(dotted: str) -> bytes:
    """First two arcs merged as 40*a+b, every arc in base-128 with continuation bit."""
    arcs = [int(a) for a in dotted.split(".")]
    if len(arcs) < 2 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] >= 40):
        raise DERError(f"invalid OID {dotted}")
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID_TAG, bytes(out))


def sequence(*items: bytes) -> bytes:
    return tlv(SEQUENCE_TAG, b"".join(items))


def set_of(*items: bytes) -> bytes:
    """DER requires SET OF elements sorted by their encoding (X.690 11.6)."""
    return tlv(SET_TAG, b"".join(sorted(items)))


def explicit(tag_no: int, inner: bytes) -> bytes:
    """[n] EXPLICIT: constructed context tag wrapping the full inner TLV."""
    return tlv(0xA0 | tag_no, inner)


def implicit_constructed(tag_no: int, content: bytes) -> bytes:
    """[n] IMPLICIT on a constructed type (SET/SEQUENCE): tag replaced, content kept."""
    return tlv(0xA0 | tag_no, content)


def utc_time(dt: datetime) -> bytes:
    dt = dt.astimezone(timezone.utc)
    if not 1950 <= dt.year < 2050:
        return tlv(GENERALIZED_TIME, dt.strftime("%Y%m%d%H%M%SZ").encode())
    return tlv(UTC_TIME, dt.strftime("%y%m%d%H%M%SZ").encode())


# --------------------------------------------------------------------------- decode

@dataclass
class Node:
    tag: int
    raw: bytes          # complete TLV
    value: bytes        # content octets
    offset: int         # offset of the tag inside the parsed buffer

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def children(self) -> list["Node"]:
        if not self.constructed:
            raise DERError(f"tag 0x{self.tag:02x} is primitive")
        return parse_all(self.value)

    def as_int(self) -> int:
        self.expect(INTEGER)
        return int.from_bytes(self.value, "big", signed=True)

    def as_oid(self) -> str:
        self.expect(OID_TAG)
        arcs, cur = [], 0
        for b in self.value:
            cur = (cur << 7) | (b & 0x7F)
            if not b & 0x80:
                arcs.append(cur)
                cur = 0
        if not arcs:
            raise DERError("empty OID")
        first = arcs[0]
        head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
        return ".".join(str(a) for a in head + arcs[1:])

    def as_time(self) -> datetime:
        text = self.value.decode("ascii")
        if self.tag == UTC_TIME:
            dt = datetime.strptime(text, "%y%m%d%H%M%SZ")
        elif self.tag == GENERALIZED_TIME:
            dt = datetime.strptime(text, "%Y%m%d%H%M%SZ")
        else:
            raise DERError("not a time value")
        return dt.replace(tzinfo=timezone.utc)

    def expect(self, tag: int) -> "Node":
        if self.tag != tag:
            raise DERError(f"expected tag 0x{tag:02x}, got 0x{self.tag:02x}")
        return self


def parse_one(buf: bytes, pos: int = 0) -> tuple[Node, int]:
    if pos + 2 > len(buf):
        raise DERError("truncated TLV")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise DERError("high tag numbers are not supported")
    first = buf[pos + 1]
    p = pos + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DERError("indefinite length is not DER")
    else:
        k = first & 0x7F
        if k > 4 or p + k > len(buf):
            raise DERError("bad length")
        length = int.from_bytes(buf[p:p + k], "big")
        if length < 0x80 or buf[p] == 0:
            raise DERError("non-minimal length encoding")
        p += k
    end = p + length
    if end > len(buf):
        raise DERError("value exceeds buffer")
    return Node(tag, bytes(buf[pos:end]), bytes(buf[p:end]), pos), end


def parse_all(buf: bytes) -> list[Node]:
    out, pos = [], 0
    while pos < len(buf):
        node, pos = parse_one(buf, pos)
        out.append(node)
    return out


def parse(buf: bytes) -> Node:
    """Parse exactly one TLV; trailing zero padding (as in PDF /Contents) is tolerated."""
    node, end = parse_one(buf, 0)
    if buf[end:].strip(b"\x00"):
        raise DERError("trailing data after DER object")
    return node
