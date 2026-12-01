"""CMS SignedData (RFC 5652) built and parsed by hand on top of `der.py`.

Structure produced (detached: no eContent, the PDF bytes are hashed separately):

ContentInfo ::= SEQUENCE {
    contentType  id-signedData,
    content [0] EXPLICIT SignedData }

SignedData ::= SEQUENCE {
    version 1,
    digestAlgorithms SET { sha256 },
    encapContentInfo SEQUENCE { id-data },            -- detached
    certificates [0] IMPLICIT SET OF Certificate,     -- signer + Root CA
    signerInfos SET { SignerInfo } }

SignerInfo ::= SEQUENCE {
    version 1,
    sid IssuerAndSerialNumber,
    digestAlgorithm sha256,
    signedAttrs [0] IMPLICIT SET OF Attribute,         -- contentType, signingTime,
                                                       -- messageDigest, signingCertificateV2
    signatureAlgorithm rsaEncryption,
    signature OCTET STRING }                           -- RSA over DER(SET OF signedAttrs)
"""

import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import der

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_DATA = "1.2.840.113549.1.7.1"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"

HASHES = {
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512),
    "1.3.14.3.2.26": ("sha1", hashes.SHA1),
}
SHA256_OID = "2.16.840.1.101.3.4.2.1"
RSA_SIG_OIDS = {OID_RSA, OID_SHA256_RSA, "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.5"}


class CMSError(ValueError):
    pass


def algorithm_id(dotted: str, with_null: bool = True) -> bytes:
    return der.sequence(der.oid(dotted), der.null()) if with_null else der.sequence(der.oid(dotted))


def attribute(oid: str, value: bytes) -> bytes:
    return der.sequence(der.oid(oid), der.set_of(value))


def cert_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def issuer_and_serial(cert: x509.Certificate) -> bytes:
    # Name is taken verbatim from the certificate so it matches byte-for-byte.
    return der.sequence(cert.issuer.public_bytes(), der.integer(cert.serial_number))


def signed_attributes(content_digest: bytes, signer_cert: x509.Certificate, signing_time: datetime) -> list[bytes]:
    ess_cert_id = der.sequence(der.octet_string(hashlib.sha256(cert_der(signer_cert)).digest()))
    signing_cert_v2 = der.sequence(der.sequence(ess_cert_id))
    return [
        attribute(OID_CONTENT_TYPE, der.oid(OID_DATA)),
        attribute(OID_SIGNING_TIME, der.utc_time(signing_time)),
        attribute(OID_MESSAGE_DIGEST, der.octet_string(content_digest)),
        attribute(OID_SIGNING_CERT_V2, signing_cert_v2),
    ]


def build_signed_data(content_digest: bytes, signer_key: rsa.RSAPrivateKey, signer_cert: x509.Certificate,
                      extra_certs: list[x509.Certificate], signing_time: datetime) -> bytes:
    attrs = signed_attributes(content_digest, signer_cert, signing_time)
    content = b"".join(sorted(attrs))                 # DER order for SET OF
    # The signature is computed over the attributes encoded as a plain SET OF (tag 0x31) ...
    to_sign = der.tlv(der.SET_TAG, content)
    # RSA private-key operation (PKCS#1 v1.5, SHA-256): library primitive.
    signature = signer_key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
    # ... but stored in SignerInfo as [0] IMPLICIT (tag 0xA0) with identical content octets.
    signed_attrs_field = der.implicit_constructed(0, content)

    signer_info = der.sequence(
        der.integer(1),
        issuer_and_serial(signer_cert),
        algorithm_id(SHA256_OID),
        signed_attrs_field,
        algorithm_id(OID_RSA),
        der.octet_string(signature),
    )
    certs = [cert_der(signer_cert)] + [cert_der(c) for c in extra_certs]
    signed_data = der.sequence(
        der.integer(1),
        der.set_of(algorithm_id(SHA256_OID)),
        der.sequence(der.oid(OID_DATA)),
        der.implicit_constructed(0, b"".join(certs)),   # order kept as-is (SET OF Certificate, CMS allows any)
        der.set_of(signer_info),
    )
    return der.sequence(der.oid(OID_SIGNED_DATA), der.explicit(0, signed_data))


# --------------------------------------------------------------------------- parse

@dataclass
class ParsedSignerInfo:
    issuer_der: bytes
    serial: int
    digest_oid: str
    signed_attrs_set: bytes | None      # DER re-tagged as SET (0x31) = bytes that were signed
    attrs: dict = field(default_factory=dict)  # oid -> list[der.Node] (attribute values)
    signature_oid: str = ""
    signature: bytes = b""


@dataclass
class ParsedSignedData:
    certificates: list[x509.Certificate]
    signers: list[ParsedSignerInfo]
    detached: bool


def parse_signed_data(blob: bytes) -> ParsedSignedData:
    try:
        root = der.parse(blob).expect(der.SEQUENCE_TAG)
        ci = root.children()
        if ci[0].as_oid() != OID_SIGNED_DATA:
            raise CMSError("ContentInfo is not SignedData")
        sd = ci[1].expect(0xA0).children()[0].expect(der.SEQUENCE_TAG).children()
        idx = 3
        encap = sd[2].children()
        detached = len(encap) == 1
        certs: list[x509.Certificate] = []
        if idx < len(sd) and sd[idx].tag == 0xA0:
            for c in sd[idx].children():
                if c.tag == der.SEQUENCE_TAG:
                    certs.append(x509.load_der_x509_certificate(c.raw))
            idx += 1
        if idx < len(sd) and sd[idx].tag == 0xA1:   # CRLs: ignored
            idx += 1
        signers = [_parse_signer(si) for si in sd[idx].expect(der.SET_TAG).children()]
    except (der.DERError, IndexError, ValueError) as exc:
        raise CMSError(f"Malformed CMS structure: {exc}") from exc
    if not signers:
        raise CMSError("CMS contains no SignerInfo")
    return ParsedSignedData(certs, signers, detached)


def _parse_signer(node: der.Node) -> ParsedSignerInfo:
    f = node.expect(der.SEQUENCE_TAG).children()
    sid = f[1]
    if sid.tag != der.SEQUENCE_TAG:
        raise CMSError("Only IssuerAndSerialNumber signer identifiers are supported")
    issuer, serial = sid.children()
    info = ParsedSignerInfo(issuer_der=issuer.raw, serial=serial.as_int(),
                            digest_oid=f[2].children()[0].as_oid(), signed_attrs_set=None)
    i = 3
    if f[i].tag == 0xA0:
        info.signed_attrs_set = der.tlv(der.SET_TAG, f[i].value)
        for a in f[i].children():
            a_oid, a_vals = a.children()
            info.attrs.setdefault(a_oid.as_oid(), []).extend(a_vals.children())
        i += 1
    info.signature_oid = f[i].children()[0].as_oid()
    info.signature = f[i + 1].expect(der.OCTET_STRING).value
    return info


# --------------------------------------------------------------------------- RSA verify (manual)

def digest_info(hash_oid: str, digest: bytes, with_null: bool = True) -> bytes:
    return der.sequence(algorithm_id(hash_oid, with_null), der.octet_string(digest))


def rsa_pkcs1v15_verify(public_key: rsa.RSAPublicKey, signature: bytes, message: bytes, hash_oid: str) -> bool:
    """RSASSA-PKCS1-v1_5 verification per RFC 8017 §8.2.2, done by hand.

    s -> m = s^e mod n -> EM, then EM is compared with a freshly *encoded*
    EMSA-PKCS1-v1_5(message) instead of being parsed (avoids Bleichenbacher'06
    style parsing flaws).
    """
    if hash_oid not in HASHES:
        return False
    nums = public_key.public_numbers()
    n, e = nums.n, nums.e
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    h = hashlib.new(HASHES[hash_oid][0], message).digest()
    for with_null in (True, False):          # RFC 8017 note 2: NULL parameters may be absent
        t = digest_info(hash_oid, h, with_null)
        if k < len(t) + 11:
            return False
        expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        if hmac.compare_digest(em, expected):
            return True
    return False
