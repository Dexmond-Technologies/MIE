#!/usr/bin/env python3
# Compares MIE's Authenticode check, which follows signify 0.9.3, certvalidator 0.11.1 and
# asn1crypto 1.5.1 (MIT; notices in THIRD-PARTY-NOTICES), with the Python reference. This test
# contains no code of those projects. Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
#
"""Authenticode check: the C++ engine against the Python reference (CI only).

    signature_parity.py PROBE REPO

PROBE is mie-signature-probe; REPO is the checkout (the reference is dexmond_mie/signature.py,
function verify_portable, with signify, certvalidator, asn1crypto and oscrypto from
requirements-signify.lock installed).

Everything is made inside this test and thrown away with its temporary folder: a root, an
issuing CA, a second issuing CA with the same name and another key, a time-stamping
certificate, several leaf certificates, an untrusted second root, and small generated
executables signed with them. No key or certificate is committed. The throwaway root is
given to BOTH sides as the root store (path + its SHA-256 as the pinned value); the real
store trust/authenticode_roots.pem is never opened.

Compared for every input:
  HARD (a difference fails the test)
    cap                the scorer's condition: status valid AND publisher_allowed
    status             for the named cases exactly; for the randomly damaged variants the
                       pair invalid/unavailable is counted separately (both mean "no cap";
                       which of the two a damaged structure gives depends on WHERE a Python
                       library notices it, which is not reproduced), every other difference
                       is hard
    publisher, publisher_allowed, issuer, issuer_spki_sha256, timestamp
    detail             where the text is the reference's own (structural precheck, leaf
                       checks up to the clock value, the valid text)
  REPORTED, NOT FAILING
    the exception class inside "signify: <class>: ..." and "verification error: <class>: ..."
    (the texts behind the class name are not reproduced)
The named cases also carry the status the REFERENCE must give; if the reference answers
otherwise the test fails, so a missing signature library cannot make the test pass empty.
"""
import datetime
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

SEED = 20261123
PROBE = sys.argv[1]
REPO = sys.argv[2]
# Optional (builds with the rules engine): mie-parity-run, for D-24's Linux half (reviewer's T-2).
PARITY_RUN = sys.argv[3] if len(sys.argv) > 3 else None
EXTRA = {}  # inputs built by build_cases() that are not named cases
sys.path.insert(0, REPO)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
DAY = datetime.timedelta(days=1)


# ----------------------------------------------------------------------------- DER
# Named cases where the strict setting is known to grant what the reference refuses (see the use).
GRANTS_BY_D19_STAMP_ORDER = ('stamp_two_suitable_other_first_rfc3161', 'stamp_two_suitable_other_first_authenticode')

def der(tag, content=b''):
    n = len(content)
    if n < 0x80:
        head = bytes([tag, n])
    else:
        digits = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        head = bytes([tag, 0x80 | len(digits)]) + digits
    return head + content


def der_int(value):
    return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, 'big'))


def oid(dotted):
    parts = [int(p) for p in dotted.split('.')]
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7f]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7f))
            part >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, bytes(out))


def seq(*items):
    return der(0x30, b''.join(items))


OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_DATA = '1.2.840.113549.1.7.1'
OID_CONTENT_TYPE = '1.2.840.113549.1.9.3'
OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4'
OID_SIGNING_TIME = '1.2.840.113549.1.9.5'
OID_COUNTER_SIGNATURE = '1.2.840.113549.1.9.6'
OID_TST_INFO = '1.2.840.113549.1.9.16.1.4'
OID_SPC_INDIRECT = '1.3.6.1.4.1.311.2.1.4'
OID_SPC_PE_IMAGE = '1.3.6.1.4.1.311.2.1.15'
OID_MS_TIMESTAMP = '1.3.6.1.4.1.311.3.3.1'
OID_PAGE_HASH_V2 = '1.3.6.1.4.1.311.2.3.2'
OID_RSA = '1.2.840.113549.1.1.1'
DIGESTS = {'sha1': ('1.3.14.3.2.26', hashes.SHA1), 'sha256': ('2.16.840.1.101.3.4.2.1', hashes.SHA256),
           'md5': ('1.2.840.113549.2.5', hashes.MD5)}
OID_NESTED_SIGNATURE = '1.3.6.1.4.1.311.2.4.1'
OID_LIFETIME_SIGNING = '1.3.6.1.4.1.311.10.3.13'
PAGE_HASH_CLASS_ID = bytes.fromhex('a6b586d5b4a12466ae05a217da8e60d6')


def alg_id(name):
    return seq(oid(DIGESTS[name][0]), der(0x05))


def attribute(type_oid, *values):
    return seq(oid(type_oid), der(0x31, b''.join(values)))


# ----------------------------------------------------------------------------- certificates
class Identity:
    def __init__(self, cert, key):
        self.cert, self.key = cert, key
        self.der = cert.public_bytes(serialization.Encoding.DER)


def make_identity(cn, issuer=None, org=None, ca=False, eku=None, key_usage='default',
                  not_before=None, not_after=None, key=None, serial=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    name = x509.Name(attrs)
    builder = (x509.CertificateBuilder()
               .subject_name(name)
               .issuer_name(issuer.cert.subject if issuer else name)
               .public_key(key.public_key())
               .serial_number(serial or x509.random_serial_number())
               .not_valid_before(not_before or NOW - 3000 * DAY)
               .not_valid_after(not_after or NOW + 3000 * DAY)
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if key_usage == 'default':
        key_usage = 'ca' if ca else 'digital_signature'
    if key_usage is not None:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=key_usage == 'digital_signature', content_commitment=False,
            key_encipherment=key_usage == 'key_encipherment', data_encipherment=False, key_agreement=False,
            key_cert_sign=key_usage == 'ca', crl_sign=key_usage == 'ca', encipher_only=False,
            decipher_only=False), critical=True)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    cert = builder.sign(issuer.key if issuer else key, hashes.SHA256())
    return Identity(cert, key)


def issuer_and_serial(identity):
    return seq(identity.cert.issuer.public_bytes(), der_int(identity.cert.serial_number))


def signer_info(identity, digest, attrs):
    """A SignerInfo whose signed attributes are `attrs` (each a DER attribute)."""
    body = b''.join(sorted(attrs))
    algorithm = DIGESTS[digest][1]()
    if isinstance(identity.key, rsa.RSAPrivateKey):
        signature, key_oid = identity.key.sign(der(0x31, body), padding.PKCS1v15(), algorithm), OID_RSA
    elif isinstance(identity.key, dsa.DSAPrivateKey):
        signature, key_oid = identity.key.sign(der(0x31, body), algorithm), '1.2.840.10040.4.1'
    else:
        signature, key_oid = identity.key.sign(der(0x31, body), ec.ECDSA(algorithm)), '1.2.840.10045.2.1'
    return signature, [der_int(1), issuer_and_serial(identity), alg_id(digest), der(0xA0, body),
                       seq(oid(key_oid), der(0x05)), der(0x04, signature)]


# ----------------------------------------------------------------------------- executables
def make_pe(plus=True, fill=0x41, section_bytes=0x200):
    """A minimal executable image: headers of 0x200 bytes and one section of `section_bytes` bytes
    (a multiple of 0x200; D-5's test uses one over 32 MiB)."""
    optional_size = 240 if plus else 224
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 0x80)
    coff = struct.pack('<HHIIIHH', 0x8664 if plus else 0x14C, 1, 0, 0, 0, optional_size, 0x22 if plus else 0x102)
    optional = bytearray(optional_size)
    struct.pack_into('<H', optional, 0, 0x20B if plus else 0x10B)
    struct.pack_into('<I', optional, 16, 0x1000)                    # entry point
    struct.pack_into('<II', optional, 32, 0x1000, 0x200)            # section and file alignment
    struct.pack_into('<I', optional, 56, 0x1000 + ((section_bytes + 0xFFF) & ~0xFFF))  # size of image
    struct.pack_into('<I', optional, 60, 0x200)                     # size of headers
    struct.pack_into('<H', optional, 68, 3)                         # subsystem
    struct.pack_into('<I', optional, 108 if plus else 92, 16)       # number of directories
    section = struct.pack('<8sIIIIIIHHI', b'.text', section_bytes, 0x1000, section_bytes, 0x200, 0, 0, 0, 0,
                          0x60000020)
    headers = bytes(dos) + b'PE\0\0' + coff + bytes(optional) + section
    assert len(headers) <= 0x200
    return headers.ljust(0x200, b'\0') + bytes([fill]) * section_bytes


def layout(pe):
    e_lfanew = struct.unpack_from('<I', pe, 0x3C)[0]
    optional = e_lfanew + 24
    plus = struct.unpack_from('<H', pe, optional)[0] == 0x20B
    return optional + 64, optional + (144 if plus else 128)


def image_digest(pe, digest, start=0, end=None, pad_to=None):
    """Digest of the image without the checksum and the certificate-table directory entry,
    restricted to [start, end), zero-padded to `pad_to`."""
    checksum, entry = layout(pe)
    end = len(pe) if end is None else end
    h = hashlib.new(digest)
    for a, b in ((0, checksum), (checksum + 4, entry), (entry + 8, len(pe))):
        a, b = max(a, start), min(b, end)
        if a < b:
            h.update(pe[a:b])
    if pad_to and (end - start) % pad_to:
        h.update(b'\0' * (pad_to - (end - start) % pad_to))
    return h.digest()


def spc_indirect(pe, digest, page_hashes=None):
    if page_hashes is None:
        link = der(0xA2, der(0x80, b''))                                       # file: empty unicode string
    else:
        tables = page_hashes if isinstance(page_hashes, list) else [page_hashes]
        serialized = der(0x31, seq(oid(OID_PAGE_HASH_V2), der(0x31, b''.join(der(0x04, x) for x in tables))))
        link = der(0xA1, der(0x04, PAGE_HASH_CLASS_ID) + der(0x04, serialized))  # moniker
    image_data = seq(der(0x03, b'\x00'), der(0xA0, link))
    return seq(seq(oid(OID_SPC_PE_IMAGE), image_data),
               seq(alg_id(digest), der(0x04, image_digest(pe, digest))))


def page_hash_table(pe, wrong=False):
    table = b''
    for start in (0, 0x200):
        digest = image_digest(pe, 'sha256', start, start + 0x200, 0x1000)
        if wrong and start == 0x200:
            digest = bytes(32)
        table += struct.pack('<I', start) + digest
    return table + struct.pack('<I', 0x400) + bytes(32)


def page_hash_entries(pe, pairs):
    """A page-hash table for the given (start, end) pairs, each with the digest signify
    expects for it, closed by the usual last entry."""
    table = b''
    for start, end in pairs:
        if start < end:
            digest = image_digest(pe, 'sha256', start, end, 0x1000)
        else:
            digest = hashlib.sha256(b'').digest()
        table += struct.pack('<I', start) + digest
    return table + struct.pack('<I', pairs[-1][1]) + bytes(32)


def authenticode_blob(pe, leaf, extra_certs, digest='sha256', timestamp=None, tsa=None, stamp_time=None,
                      wrong_stamp_digest=False, page_hashes=None, nested=None, leaf_last=False,
                      stamp_before=(), stamp_after=(), stamp_digest='sha256', leftover=None):
    """The PKCS#7 SignedData (ContentInfo) of an Authenticode signature over `pe`. `leftover`:
    (place, bytes) put after the last element at that place (SG-4); in signed regions before
    the signing, so that only the leftover can be the reason for a refusal."""
    place, extra = leftover or (None, b'')

    def x(name):
        return extra if place == name else b''
    spc = spc_indirect(pe, digest, page_hashes)
    if place == 'spc_end':
        spc = der(0x30, seq_contents(spc) + extra)
    spc_contents = spc[len(spc) - len(seq_contents(spc)):]
    content_digest = hashlib.new(digest, spc_contents).digest()
    attrs = [seq(oid(OID_CONTENT_TYPE), der(0x31, oid(OID_SPC_INDIRECT)), x('signed_attr_values_end')),
             attribute(OID_MESSAGE_DIGEST, der(0x04, content_digest))]
    signature, fields = signer_info(leaf, digest, attrs)
    certs = [c.der for c in extra_certs] + [leaf.der] if leaf_last else [leaf.der] + [c.der for c in extra_certs]
    stamped = hashlib.new(stamp_digest, b'wrong' if wrong_stamp_digest else signature).digest()
    unsigned = []
    if nested:
        unsigned.append(attribute(OID_NESTED_SIGNATURE, *nested))
    if timestamp == 'authenticode':
        when = stamp_time.strftime('%y%m%d%H%M%SZ').encode()
        counter_attrs = [attribute(OID_CONTENT_TYPE, oid(OID_DATA)),
                         attribute(OID_SIGNING_TIME, der(0x17, when)),
                         attribute(OID_MESSAGE_DIGEST, der(0x04, stamped))]
        _, counter_fields = signer_info(tsa, stamp_digest, counter_attrs)
        unsigned.append(seq(oid(OID_COUNTER_SIGNATURE), der(0x31, seq(*counter_fields)), x('unsigned_attr_values_end')))
        certs.extend(c.der for c in (*stamp_before, tsa, *stamp_after))
    elif timestamp == 'rfc3161':
        when = stamp_time.strftime('%Y%m%d%H%M%SZ').encode()
        tst = seq(der_int(1), oid('1.2.3.4'), seq(alg_id(stamp_digest), der(0x04, stamped)), der_int(7),
                  der(0x18, when))
        token_attrs = [attribute(OID_CONTENT_TYPE, oid(OID_TST_INFO)),
                       attribute(OID_MESSAGE_DIGEST, der(0x04, hashlib.new(stamp_digest, tst).digest()))]
        _, token_fields = signer_info(tsa, stamp_digest, token_attrs)
        token = seq(oid(OID_SIGNED_DATA), der(0xA0, seq(
            der_int(3), der(0x31, alg_id(stamp_digest)), seq(oid(OID_TST_INFO), der(0xA0, der(0x04, tst))),
            der(0xA0, b''.join(c.der for c in (*stamp_before, tsa, *stamp_after))), der(0x31, seq(*token_fields)))))
        unsigned.append(attribute(OID_MS_TIMESTAMP, token))
    if unsigned:
        fields.append(der(0xA1, b''.join(unsigned)))
    fields.append(x('signer_end'))
    signed_data = seq(der_int(1), der(0x31, alg_id(digest)), seq(oid(OID_SPC_INDIRECT), der(0xA0, spc)),
                      der(0xA0, b''.join(certs)), der(0x31, seq(*fields)), x('signed_data_end'))
    return seq(oid(OID_SIGNED_DATA), der(0xA0, signed_data + x('content_info_wrapper')), x('content_info_end'))


def seq_contents(element):
    """The content bytes of a DER element."""
    n = element[1]
    if n < 0x80:
        return element[2:2 + n]
    count = n & 0x7f
    return element[2 + count:]


def attach(pe, blobs):
    """`pe` with a certificate table holding `blobs` (one entry each)."""
    table = b''
    for blob in blobs:
        entry = struct.pack('<IHH', 8 + len(blob), 0x0200, 0x0002) + blob
        table += entry.ljust((len(entry) + 7) & ~7, b'\0')
    out = bytearray(pe)
    struct.pack_into('<II', out, layout(pe)[1], len(pe), len(table))
    return bytes(out) + table


def der_path(blob, target):
    """Where the byte `target` of the DER text `blob` lies: the chain of elements around it,
    outermost first, each as tag@offset+length, and whether the byte is in the header (tag or
    length bytes) or the content of the innermost one. Only constructed elements are entered."""
    path, start, end = [], 0, len(blob)
    while True:
        pos, found = start, False
        while pos + 2 <= end:
            tag, n, head = blob[pos], blob[pos + 1], 2
            if n & 0x80:
                count = n & 0x7f
                if count == 0 or count > 4 or pos + 2 + count > end:
                    break
                n, head = int.from_bytes(blob[pos + 2:pos + 2 + count], 'big'), 2 + count
            if pos + head + n > end:
                break
            if pos <= target < pos + head + n:
                where = 'header' if target < pos + head else 'content'
                path.append(f'{tag:02x}@{pos}+{head + n}:{where}')
                if where == 'content' and tag & 0x20:
                    start, end, found = pos + head, pos + head + n, True
                break
            pos += head + n
        if not found:
            return ' > '.join(path) or 'outside any element'


def describe_mutation(base, changed, where, kind, table_at):
    """One line for a damaged variant: where, what, the bytes around it before and after, and
    the ASN.1 elements of the ORIGINAL signature the first changed byte lies in."""
    a, b = max(0, where - 8), min(len(base), where + 8)
    text = f'{kind} at file offset {where}; before {base[a:b].hex()} after {changed[a:b].hex()}'
    if where < table_at:
        return text + '; in the image (headers or section), not in the certificate table'
    inside = where - table_at
    if inside < 8:
        return text + '; in the WIN_CERTIFICATE header (dwLength, revision, type)'
    blob = base[table_at + 8:]
    return text + f'; blob offset {inside - 8}; elements: {der_path(blob, inside - 8)}'


# ----------------------------------------------------------------------------- the inputs
def build_cases():
    code = [ExtendedKeyUsageOID.CODE_SIGNING]
    root = make_identity('MIE Test Root', ca=True)
    other_root = make_identity('MIE Other Root', ca=True)
    inter = make_identity('Test Issuing CA', issuer=root, ca=True)
    inter_other_key = make_identity('Test Issuing CA', issuer=root, ca=True)
    other_inter = make_identity('Test Issuing CA', issuer=other_root, ca=True)
    tsa = make_identity('Test TSA', issuer=root, eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    leaf = make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code)
    expired = make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code,
                            not_before=NOW - 800 * DAY, not_after=NOW - 400 * DAY)
    no_eku = make_identity('Test Publisher', issuer=inter, org='Test Publisher')
    server_eku = make_identity('Test Publisher', issuer=inter, org='Test Publisher',
                               eku=[ExtendedKeyUsageOID.SERVER_AUTH])
    no_ku = make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code, key_usage=None)
    wrong_ku = make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code,
                             key_usage='key_encipherment')
    stranger = make_identity('Other Publisher', issuer=inter, org='Other Publisher', eku=code)
    cn_only = make_identity('Test Publisher', issuer=inter, eku=code)
    rejected = make_identity('Rejected Leaf', issuer=inter, org='Test Publisher', eku=code)
    other_key_leaf = make_identity('Test Publisher', issuer=inter_other_key, org='Test Publisher', eku=code)
    untrusted_leaf = make_identity('Test Publisher', issuer=other_inter, org='Test Publisher', eku=code)
    # SC-L1: a second PINNED root whose own validity has ended. Its intermediate and leaf are valid
    # now. The walker, like certvalidator, does not date the trust anchor (authenticode.cpp,
    # tolerate_anchor_dates); OpenSSL's second check does. Own names, so no other case's path changes.
    expired_root = make_identity('MIE Expired Test Root', ca=True,
                                 not_before=NOW - 3000 * DAY, not_after=NOW - 10 * DAY)
    expired_root_inter = make_identity('Expired Root Issuing CA', issuer=expired_root, ca=True)
    expired_root_leaf = make_identity('Test Publisher', issuer=expired_root_inter, org='Test Publisher', eku=code)

    policy = {'publishers': ['Test Publisher'],
              'issuing_intermediates': [{'cn': 'Test Issuing CA', 'spki_sha256': hashlib.sha256(
                  inter.cert.public_key().public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()},
                                        {'cn': 'Expired Root Issuing CA', 'spki_sha256': hashlib.sha256(
                  expired_root_inter.cert.public_key().public_bytes(
                      serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()}],
              'rejected_issuers': ['Some Rejected CA'], 'rejected_leaf_cns': ['Rejected Leaf']}
    roots_pem = root.cert.public_bytes(serialization.Encoding.PEM) + \
        expired_root.cert.public_bytes(serialization.Encoding.PEM)

    pe = make_pe()
    pe32 = make_pe(plus=False)
    mid = NOW - 600 * DAY
    cases = []  # (name, bytes, status the reference must give or None, cap the reference must give or None)

    def add(name, data, status=None, cap=None):
        cases.append((name, data, status, cap))

    def signed(image, who, extra, **kw):
        return attach(image, [authenticode_blob(image, who, extra, **kw)])

    good = signed(pe, leaf, [inter])
    # D-5 (§25.2): a signed program over 32 MiB, kept apart from the named cases (its size).
    EXTRA['big_signed'] = signed(make_pe(section_bytes=33 * 1024 * 1024), leaf, [inter])
    # D-12: 8 KiB of high-entropy bytes after the section, then the certificate table (the digest
    # covers the 8 KiB). Kept apart from the named cases.
    EXTRA['d12_signed'] = signed(make_pe() + d12_noise(8192), leaf, [inter])
    # D-13: the same image with a good first entry and a second entry signed under an untrusted root.
    d13_image = make_pe() + d12_noise(8192)
    EXTRA['d13_two_entries'] = attach(d13_image, [authenticode_blob(d13_image, leaf, [inter]),
                                                  authenticode_blob(d13_image, untrusted_leaf, [other_inter, other_root])])
    add('valid_sha256', good, 'valid', True)
    add('valid_sha1_digest', signed(pe, leaf, [inter], digest='sha1'), 'valid', True)
    add('valid_pe32', signed(pe32, leaf, [inter]), 'valid', True)
    add('root_in_certificate_set', signed(pe, leaf, [inter, root]))   # no asserted status: compared only
    stamped_a = signed(pe, leaf, [inter], timestamp='authenticode', tsa=tsa, stamp_time=NOW - 10 * DAY)
    stamped_r = signed(pe, leaf, [inter], timestamp='rfc3161', tsa=tsa, stamp_time=NOW - 10 * DAY)
    add('valid_stamp_authenticode', stamped_a, 'valid', True)
    add('valid_stamp_rfc3161', stamped_r, 'valid', True)
    add('expired_leaf_no_stamp', signed(pe, expired, [inter]), 'invalid', False)
    add('expired_leaf_stamp_authenticode',
        signed(pe, expired, [inter], timestamp='authenticode', tsa=tsa, stamp_time=mid), 'valid', True)
    add('expired_leaf_stamp_rfc3161',
        signed(pe, expired, [inter], timestamp='rfc3161', tsa=tsa, stamp_time=mid), 'valid', True)
    add('stamp_after_expiry_rfc3161',
        signed(pe, expired, [inter], timestamp='rfc3161', tsa=tsa, stamp_time=NOW - 100 * DAY), 'invalid', False)
    add('stamp_wrong_digest_authenticode',
        signed(pe, leaf, [inter], timestamp='authenticode', tsa=tsa, stamp_time=mid, wrong_stamp_digest=True),
        'invalid', False)
    add('stamp_wrong_digest_rfc3161',
        signed(pe, leaf, [inter], timestamp='rfc3161', tsa=tsa, stamp_time=mid, wrong_stamp_digest=True),
        'invalid', False)
    add('stamp_by_code_signing_cert',
        signed(pe, leaf, [inter], timestamp='rfc3161', tsa=leaf, stamp_time=mid), 'invalid', False)
    add('untrusted_root', signed(pe, untrusted_leaf, [other_inter, other_root]), 'invalid', False)
    add('missing_intermediate', signed(pe, leaf, []), 'invalid', False)
    add('leaf_without_eku', signed(pe, no_eku, [inter]), 'invalid', False)
    add('leaf_with_server_eku', signed(pe, server_eku, [inter]), 'invalid', False)
    add('leaf_without_key_usage', signed(pe, no_ku, [inter]), 'valid', True)
    add('leaf_key_usage_without_signing', signed(pe, wrong_ku, [inter]), 'invalid', False)
    add('publisher_not_listed', signed(pe, stranger, [inter]), 'valid', False)
    add('publisher_without_organization', signed(pe, cn_only, [inter]), 'valid', False)
    add('rejected_leaf_name', signed(pe, rejected, [inter]), 'valid', False)
    add('issuer_same_name_other_key', signed(pe, other_key_leaf, [inter_other_key]), 'valid', False)
    # SC-L1: no asserted reference status (compared only); the shipped setting is asserted in main().
    add('expired_pinned_root', signed(pe, expired_root_leaf, [expired_root_inter]))

    # the image changed after signing
    changed = bytearray(good)
    changed[0x300] ^= 1
    add('digest_mismatch', bytes(changed), 'invalid', False)
    # the checksum field is outside the digest: changing it keeps the signature valid
    checksum_changed = bytearray(good)
    checksum_changed[layout(pe)[0]] ^= 0xFF
    add('checksum_changed', bytes(checksum_changed), 'valid', True)

    # structure of the certificate table
    add('bytes_appended', good + b'\0' * 8, 'invalid', False)
    add('bytes_appended_nonzero', good + b'EVIL' * 2, 'invalid', False)
    add('file_cut', good[:-16], 'invalid', False)
    table_at = len(pe)
    shorter = bytearray(good)
    struct.pack_into('<I', shorter, layout(pe)[1] + 4, len(good) - table_at - 8)
    add('table_size_too_small', bytes(shorter), 'invalid', False)
    huge = bytearray(good)
    struct.pack_into('<I', huge, layout(pe)[1] + 4, 2 * 1024 * 1024)
    add('table_over_limit', bytes(huge), 'invalid', False)
    for name, offset, value in (('wrong_length_field', 0, struct.pack('<I', 9)),
                                ('length_field_too_long', 0, struct.pack('<I', 0x00FFFFFF)),
                                ('wrong_revision', 4, struct.pack('<H', 0x0100)),
                                ('wrong_type', 6, struct.pack('<H', 0x0001)),
                                ('not_a_sequence', 8, b'\x31'),
                                ('long_form_length', 9, b'\x83')):
        broken = bytearray(good)
        broken[table_at + offset:table_at + offset + len(value)] = value
        add(name, bytes(broken), 'invalid', False)
    blob = authenticode_blob(pe, leaf, [inter])
    pad = (-(8 + len(blob))) % 8
    if pad:
        dirty = bytearray(good)
        dirty[-1] = 0x55
        add('nonzero_alignment', bytes(dirty), 'invalid', False)
    else:
        print('NOT RUN  nonzero_alignment: this signature needs no alignment bytes')

    # more than one entry: the reference verifies only the first (numbered difference D-13)
    add('two_entries_same', attach(pe, [blob, blob]), 'valid', True)
    add('second_entry_untrusted',
        attach(pe, [blob, authenticode_blob(pe, untrusted_leaf, [other_inter, other_root])]), 'valid', True)
    add('first_entry_untrusted',
        attach(pe, [authenticode_blob(pe, untrusted_leaf, [other_inter, other_root]), blob]), 'invalid', False)
    garbage = seq(oid(OID_DATA), der(0xA0, der(0x04, b'x' * 300)))
    add('second_entry_not_signed_data', attach(pe, [blob, garbage]), 'unavailable', False)

    # signature bytes damaged
    flipped = bytearray(good)
    flipped[len(flipped) - pad - 5] ^= 0x10          # inside the signer's signature (the blob's last element)
    add('signature_bit_flipped', bytes(flipped), 'invalid', False)

    # page hashes (no asserted status: the comparison with the reference is the check)
    add('page_hashes_right', signed(pe, leaf, [inter], page_hashes=page_hash_table(pe)))
    add('page_hashes_wrong', signed(pe, leaf, [inter], page_hashes=page_hash_table(pe, wrong=True)))
    add('page_hashes_cut', signed(pe, leaf, [inter], page_hashes=page_hash_table(pe)[:-3]))
    # signify accepts more than one table and an offset that does not grow (indirect_data.py:157-170,
    # 194-217); the engine keeps that and bounds the total work instead. No asserted status.
    add('page_hashes_two_tables',
        signed(pe, leaf, [inter], page_hashes=[page_hash_table(pe), page_hash_table(pe)]))
    add('page_hashes_offset_repeated',
        signed(pe, leaf, [inter], page_hashes=page_hash_entries(pe, [(0, 0x200), (0x200, 0x200), (0x200, 0x400)])))
    add('page_hashes_offset_decreasing',
        signed(pe, leaf, [inter], page_hashes=struct.pack('<I', 0x200) + bytes(32) + struct.pack('<I', 0) + bytes(32)))

    # reviewer's condition 6: other key types, MD5, nested signatures, lifetime signing. No asserted
    # status (the reference's answer is not known from reading): compared with the reference only.
    # A case that cannot even be built here is printed as NOT RUN, with the reason.
    def extra(name, build):
        try:
            add(name, build())
        except Exception as e:  # noqa: BLE001
            print(f'NOT RUN  {name}: cannot be built here ({type(e).__name__}: {e})')

    def with_key(key):
        return make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code, key=key)

    extra('signer_dsa_2048', lambda: signed(pe, with_key(dsa.generate_private_key(key_size=2048)), [inter]))
    extra('signer_ecdsa_p256', lambda: signed(pe, with_key(ec.generate_private_key(ec.SECP256R1())), [inter]))
    extra('signer_ecdsa_p384', lambda: signed(pe, with_key(ec.generate_private_key(ec.SECP384R1())), [inter]))
    extra('digest_md5', lambda: signed(pe, leaf, [inter], digest='md5'))
    # SG-2b: a SECOND certificate-table entry made with MD5, or carrying a cut page-hash table. The
    # reference only parses further entries (valid, cap); the shipped setting verifies every entry
    # (D-13) and must refuse these like a first entry (D-21, D-22).
    extra('second_entry_md5', lambda: attach(pe, [blob, authenticode_blob(pe, leaf, [inter], digest='md5')]))
    extra('second_entry_page_hashes_cut', lambda: attach(
        pe, [blob, authenticode_blob(pe, leaf, [inter], page_hashes=page_hash_table(pe)[:-3])]))
    # SG-4 (D-23): bytes after the last element at seven places: `05 00` is one more well-formed
    # element, a lone `30` is not an element. No asserted reference status (compared; the
    # invalid/unavailable split is not reproduced); the shipped setting is asserted in main().
    for place in ('signer_end', 'signed_data_end', 'signed_attr_values_end', 'unsigned_attr_values_end',
                  'content_info_end', 'content_info_wrapper', 'spc_end'):
        for kind, extra_bytes in (('element', b'\x05\x00'), ('garbage', b'\x30')):
            stamp = ({'timestamp': 'authenticode', 'tsa': tsa, 'stamp_time': NOW - 10 * DAY}
                     if place == 'unsigned_attr_values_end' else {})
            add(f'leftover_{place}_{kind}', signed(pe, leaf, [inter], leftover=(place, extra_bytes), **stamp))
        # after the signer's unsigned attributes themselves (a time-stamped base: the extra follows [1])
        add(f'leftover_signer_after_unsigned_{kind}', signed(pe, leaf, [inter], leftover=('signer_end', extra_bytes),
                                                             timestamp='authenticode', tsa=tsa, stamp_time=NOW - 10 * DAY))
    # an MD5 time-stamp over an expired leaf: the reference trusts it; the shipped setting must not (D-21)
    extra('stamp_md5_rfc3161', lambda: signed(pe, expired, [inter], timestamp='rfc3161', tsa=tsa, stamp_time=mid,
                                              stamp_digest='md5'))
    extra('stamp_md5_authenticode', lambda: signed(pe, expired, [inter], timestamp='authenticode', tsa=tsa,
                                                   stamp_time=mid, stamp_digest='md5'))
    inner = authenticode_blob(pe, leaf, [inter], digest='sha1')
    extra('nested_one_level', lambda: signed(pe, leaf, [inter], nested=[inner]))
    extra('nested_two_levels', lambda: signed(
        pe, leaf, [inter], nested=[authenticode_blob(pe, leaf, [inter], digest='sha1', nested=[inner])]))
    extra('nested_two_side_by_side', lambda: signed(pe, leaf, [inter], nested=[inner, inner]))
    extra('nested_untrusted', lambda: signed(
        pe, leaf, [inter], nested=[authenticode_blob(pe, untrusted_leaf, [other_inter, other_root])]))
    extra('nested_not_signed_data', lambda: signed(pe, leaf, [inter], nested=[garbage]))
    lifetime = code + [x509.ObjectIdentifier(OID_LIFETIME_SIGNING)]
    extra('lifetime_no_stamp', lambda: signed(
        pe, make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=lifetime), [inter]))
    extra('lifetime_with_stamp', lambda: signed(
        pe, make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=lifetime), [inter],
        timestamp='rfc3161', tsa=tsa, stamp_time=NOW - 10 * DAY))

    def lifetime_expired():
        return make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=lifetime,
                             not_before=NOW - 800 * DAY, not_after=NOW - 400 * DAY)
    extra('lifetime_expired_no_stamp', lambda: signed(pe, lifetime_expired(), [inter]))
    extra('lifetime_expired_stamp_rfc3161', lambda: signed(
        pe, lifetime_expired(), [inter], timestamp='rfc3161', tsa=tsa, stamp_time=mid))
    extra('lifetime_expired_stamp_authenticode', lambda: signed(
        pe, lifetime_expired(), [inter], timestamp='authenticode', tsa=tsa, stamp_time=mid))

    # reviewer's finding SG-1 (B-3632): two certificates with the SAME issuer name and serial number.
    # `twin` holds the allowed publisher's name; `real_signer` (another name, another key) makes the
    # signature. The reference names as signer the FIRST of the two in the file, whichever key signed
    # (numbered difference D-19). No asserted reference status; the shipped setting is asserted in main().
    twin = make_identity('Test Publisher', issuer=inter, org='Test Publisher', eku=code)
    real_signer = make_identity('Other Publisher', issuer=inter, org='Other Publisher', eku=code,
                                serial=twin.cert.serial_number)
    add('same_serial_allowed_name_first', signed(pe, real_signer, [twin, inter], leaf_last=True))
    add('same_serial_real_signer_first', signed(pe, real_signer, [twin, inter]))
    # the same for the timestamp (r-01, B-3632 follow-up): `tsa` is a proper time-stamping certificate;
    # `real_counter` has the same issuer name and serial number, another key and NO time-stamping usage
    # (code signing), and makes the countersignature. The leaf is expired, so only an accepted timestamp
    # could make the file valid. No asserted reference status; the shipped setting is asserted in main().
    real_counter = make_identity('Not A TSA', issuer=root, eku=code, serial=tsa.cert.serial_number)
    for kind in ('rfc3161', 'authenticode'):
        add(f'stamp_same_serial_proper_first_{kind}', signed(
            pe, expired, [inter], timestamp=kind, tsa=real_counter, stamp_time=mid, stamp_before=[tsa]))
        add(f'stamp_same_serial_real_first_{kind}', signed(
            pe, expired, [inter], timestamp=kind, tsa=real_counter, stamp_time=mid, stamp_after=[tsa]))

    # the case that can tell WHICH time-stamping certificate was judged (r-01): two SUITABLE time-stamping
    # certificates under the test root with the same issuer name and serial number and different keys.
    # `stamper` makes the countersignature and is valid at the stamped time; `late_twin` is a proper
    # time-stamping certificate too, but only valid from 100 days ago, i.e. NOT at the stamped time
    # (600 days ago). The leaf is expired, so the file is valid only if the time-stamp is accepted.
    # Judging `stamper` (the one that verified) accepts the time; judging `late_twin` does not.
    # No asserted reference status; the shipped setting is asserted in main().
    stamper = make_identity('Test TSA Two', issuer=root, eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    late_twin = make_identity('Test TSA Two', issuer=root, eku=[ExtendedKeyUsageOID.TIME_STAMPING],
                              serial=stamper.cert.serial_number, not_before=NOW - 100 * DAY)
    for kind in ('rfc3161', 'authenticode'):
        add(f'stamp_two_suitable_other_first_{kind}', signed(
            pe, expired, [inter], timestamp=kind, tsa=stamper, stamp_time=mid, stamp_before=[late_twin]))
        add(f'stamp_two_suitable_real_first_{kind}', signed(
            pe, expired, [inter], timestamp=kind, tsa=stamper, stamp_time=mid, stamp_after=[late_twin]))

    # not signed at all
    add('unsigned', pe, 'unsigned', False)
    add('unsigned_pe32', pe32, 'unsigned', False)
    add('not_an_executable', b'hello, this is a text file\n' * 20, 'invalid', False)
    add('empty', b'', 'invalid', False)
    add('short_header', pe[:0x90], 'invalid', False)

    # randomly damaged variants of three signed files (fixed seed)
    rng = random.Random(SEED)
    variants = []
    mutations = {}
    for base_name, base in (('valid_sha256', good), ('valid_stamp_authenticode', stamped_a),
                            ('valid_stamp_rfc3161', stamped_r)):
        for index in range(120):
            data = bytearray(base)
            where = rng.randrange(table_at, len(data)) if index % 6 else rng.randrange(0, table_at)
            kind = rng.randrange(3)
            if kind == 0:
                data[where] ^= 1 << rng.randrange(8)
            elif kind == 1:
                data[where] = rng.randrange(256)
            else:
                length = rng.randrange(1, 9)
                data[where:where + length] = bytes(rng.randrange(256) for _ in range(length))[:len(data) - where]
            name = f'v_{base_name}_{index:03d}'
            variants.append((name, bytes(data)))
            mutations[name] = describe_mutation(base, bytes(data), where, ('bit flip', 'byte set', 'bytes overwritten')[kind],
                                                table_at)
    return cases, variants, roots_pem, policy, mutations


# ----------------------------------------------------------------------------- comparison
def reference_result(ref, data, roots_path, pinned, policy):
    return ref.verify_portable('unused', store_path=roots_path, pinned_sha256=pinned, data=data,
                               policy=policy, timeout=120.0)


def error_class(detail):
    for prefix in ('signify: ', 'verification error: '):
        if detail.startswith(prefix):
            return detail[len(prefix):].split(':', 1)[0]
    return None


def own_text(detail):
    """True if the whole text is the reference's own and must be equal."""
    return error_class(detail) is None and 'not valid at' not in detail


def engine_part(ref, inputs, tmp, roots_path, pinned, policy):
    """Reviewer's condition 5 (board B-3630): does the reference ENGINE give another score, verdict
    or finding for a signature that is 'invalid' than for one that is 'unavailable' or 'unsigned'?
    Part 1 scans named cases with the real check (throwaway store). Part 2 scans ONE file with
    the signature step forced to each answer in turn, so that nothing but the answer differs.
    Returns the lines that must fail the test."""
    from dexmond_mie.core import Engine
    failures = []
    work = os.path.join(tmp, 'engine')
    os.mkdir(work)
    rules_copy = os.path.join(work, 'rules')
    shutil.copytree(os.path.join(REPO, 'rules'), rules_copy)
    rep_copy = os.path.join(work, 'reputation.json')
    shutil.copy(os.path.join(REPO, 'data', 'reputation.json'), rep_copy)
    # The reference's rules state for this part, printed once (reviewer's ruling W1, 2026-12-14): the Windows
    # job has no reference build of yara-python, so there the reference engine runs with its rules OFF
    # ("YARA-OFF"); on Linux it runs with the reference YARA 4.6.0 binding. The question asked here (does
    # 'invalid' score like 'unavailable' and 'unsigned'?) compares the reference with itself either way.
    printed = []

    def scan(name, verifier):
        engine = Engine(rules_dir=rules_copy, reputation_db=rep_copy, use_reputation=False, auto_evolution=False,
                        signature_verifier=verifier, trusted_publishers=policy['publishers'])
        if not printed:
            printed.append(True)
            yara_module = sys.modules.get('yara')
            print(f"engine part: the reference engine's rules state is {engine.yara_engine.status} on {sys.platform} "
                  f"(YARA library {getattr(yara_module, 'YARA_VERSION', 'none: yara-python is not installed')})"
                  + ('; YARA-OFF here, as ruled (W1)' if engine.yara_engine.status == 'YARA-OFF' else ''))
        # A new folder for every scan, the same file name: on Windows the reference keeps a
        # scanned executable open, so the same path cannot be written a second time.
        folder = tempfile.mkdtemp(prefix='scan-', dir=work)
        path = os.path.join(folder, name + '.exe')
        with open(path, 'wb') as f:
            f.write(inputs[name])
        result = engine.scan_file(path)
        signature = (result.get('details') or {}).get('signature')
        view = {'score': result.get('score'), 'verdict': result.get('verdict'),
                'findings': sorted((f.get('category', ''), f.get('weight'), f.get('description', ''))
                                   for f in result.get('findings', []))}
        return view, signature

    def real(path, data=None, scanned_stat=None):
        return ref.verify_portable(path, store_path=roots_path, pinned_sha256=pinned, data=data,
                                   scanned_stat=scanned_stat, policy=policy, timeout=120.0)

    print('--- the reference ENGINE on named cases (real signature check, throwaway store) ---')
    reached = False
    for name in ('valid_sha256', 'publisher_not_listed', 'digest_mismatch', 'bytes_appended', 'untrusted_root',
                 'second_entry_not_signed_data', 'unsigned'):
        if name not in inputs:
            continue
        view, signature = scan(name, real)
        reached = reached or signature is not None
        status = signature.get('status') if signature else 'SIGNATURE STEP NOT REACHED (the executable did not parse)'
        print(f"ENGINE {name}: signature {status}; score {view['score']} {view['verdict']!r}; "
              f"findings {json.dumps(view['findings'])}")

    print('--- the reference ENGINE on ONE file with the signature answer forced ---')
    forced = {}
    for label, answer in (
            ('invalid', {'status': 'invalid', 'publisher': None, 'detail': 'forced A'}),
            ('invalid, other text', {'status': 'invalid', 'publisher': None, 'detail': 'signify: X: forced B'}),
            ('unavailable', {'status': 'unavailable', 'publisher': None, 'detail': 'verification error: forced C'}),
            ('unsigned', {'status': 'unsigned', 'publisher': None, 'detail': 'forced D'}),
            ('valid, publisher not allowed', {'status': 'valid', 'publisher': policy['publishers'][0],
                                              'publisher_allowed': False, 'detail': 'forced E'}),
            ('valid, publisher allowed', {'status': 'valid', 'publisher': policy['publishers'][0],
                                          'publisher_allowed': True, 'detail': 'forced F'})):
        view, signature = scan('digest_mismatch', lambda path, data=None, scanned_stat=None, a=answer: dict(a))
        forced[label] = view
        print(f"FORCED {label}: step reached: {signature is not None}; score {view['score']} {view['verdict']!r}; "
              f"findings {json.dumps(view['findings'])}")
        reached = reached and signature is not None
    if not reached:
        print('NOT RUN  the engine never reached its signature step on these files; the question is not answered')
        failures.append('engine part: the reference engine did not reach its signature step')
        return failures
    base = forced['invalid']
    for label in ('invalid, other text', 'unavailable', 'unsigned', 'valid, publisher not allowed'):
        same = forced[label] == base
        print(f"{'PASS' if same else 'FAIL'}  engine result for '{label}' equals the result for 'invalid': {same}")
        if not same:
            failures.append(f"engine part: '{label}' gives {forced[label]!r}, 'invalid' gives {base!r}: "
                            f'the split between these answers changes the result and must be reproduced')
    return failures


def handle_test(inputs, tmp, roots_path, pinned, policy_path):
    """The cap path on Windows (reviewer's ruling after B-3632; it replaces "deny-write on every scan").
    General scans keep their sharing. Only when a file would get the cap, the parent opens it a
    SECOND time WITHOUT write sharing (reading and deleting stay shared), hashes through that
    handle (equal to the worker's bytes, or no cap) and runs WinVerifyTrust on that handle.
    The probe mode 'shipped-pause' does exactly that and then waits for a line on standard input.
    During the wait this test
      1. tries to OVERWRITE the file in place: the system must refuse (no write sharing);
      2. RENAMES another file over the path (possible: delete sharing): the walker's answer must
         be for the original bytes, and the probe's identity comparison (volume serial number and
         file index of the handle against the path's) must say "different" or "path gone".
    And it MEASURES, on a real program with an embedded signature that WinVerifyTrust accepts
    (found on this machine, COPIED into the test's folder, the original never touched), whether
    WinVerifyTrust judges the open handle or re-opens the path after the rename.
    Windows only. Returns the lines that must fail the test."""
    if os.name != 'nt':
        print('NOT RUN  cap-path handle test: Windows only')
        return []
    failures = []
    unsigned = os.path.join(tmp, 'handle-unsigned.bin')
    not_accepted = ('WinVerifyTrust did not accept', 'no open file handle', 'not well formed', "not the file's digest")

    def run(source_bytes, label, changes):
        """One probe run on a private copy; `changes` are tried while the probe waits."""
        work = tempfile.mkdtemp(prefix='handle-', dir=tmp)
        path = os.path.join(work, 'subject.bin')
        with open(path, 'wb') as f:
            f.write(source_bytes)
        with open(unsigned, 'wb') as f:
            f.write(inputs['unsigned'])
        proc = subprocess.Popen([PROBE, roots_path, pinned, policy_path, work, 'shipped-pause'],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        answer, outcome = None, {}
        try:
            while True:
                raw = proc.stdout.readline()
                if not raw:
                    break
                line = json.loads(raw.decode('ascii'))
                if line.get('record') == 'opened':
                    for name, change in changes:
                        try:
                            change(path)
                            outcome[name] = 'went through'
                        except OSError as e:
                            outcome[name] = f'REFUSED by the system ({e})'
                    proc.stdin.write(b'\n')
                    proc.stdin.flush()
                elif 'file' in line:
                    answer = line
            proc.wait(timeout=300)
        finally:
            if proc.poll() is None:
                proc.kill()
        for name, result in outcome.items():
            print(f'HANDLE  {label}: {name}: {result}')
        if answer is not None:
            print(f"HANDLE  {label}: walker {answer['status']} publisher {answer.get('publisher')!r}; cap handle opened "
                  f"{answer.get('cap_handle_opened')}, its bytes equal the walker's {answer.get('cap_handle_bytes_equal')}; "
                  f"second check {answer.get('second_check')} ({answer.get('second_check_reason')!r}); "
                  f"path identity after the check: {answer.get('path_identity_after_check')}")
        return answer, outcome

    def overwrite(path):
        with open(path, 'r+b') as f:
            f.write(inputs['unsigned'])
            f.truncate()

    def rename_over(path):
        os.replace(unsigned, path)

    def rename_away_and_put_another(path):
        # Windows refuses a rename OVER an open file, but lets the open original be renamed AWAY
        # (delete sharing) and another file be moved INTO its name.
        os.replace(path, path + '.moved-away')
        os.replace(unsigned, path)

    SWAP = 'rename the open file away and move another file into its name'

    # 1 and 2 on the generated, validly signed file (walker: valid)
    answer, outcome = run(inputs['valid_sha256'], 'generated file', [('overwrite in place', overwrite),
                                                                    ('rename another file over the path', rename_over),
                                                                    (SWAP, rename_away_and_put_another)])
    if answer is None:
        return ['cap-path handle test: the probe gave no answer']
    refused = outcome.get('overwrite in place', '').startswith('REFUSED')
    print(f"{'PASS' if refused else 'FAIL'}  cap path: an overwrite while the cap handle is open is refused by the system")
    if not refused:
        failures.append('cap path: the file could be overwritten while the no-write-sharing handle was open')
    follows = answer['status'] == 'valid' and answer.get('cap_handle_bytes_equal') is True
    print(f"{'PASS' if follows else 'FAIL'}  cap path: the walker's answer is for the ORIGINAL bytes and the cap handle read the same bytes")
    if not follows:
        failures.append(f'cap path: answer not for the original bytes: {answer!r}')
    replaced = [name for name in ('rename another file over the path', SWAP) if outcome.get(name) == 'went through']
    if replaced:
        caught = answer.get('path_identity_after_check') in ('different', 'path gone')
        print(f"{'PASS' if caught else 'FAIL'}  cap path: the path now names another file ({'; '.join(replaced)}) and "
              f"the identity comparison says {answer.get('path_identity_after_check')!r}")
        if not caught:
            failures.append(f'cap path: another file behind the path was not caught by the identity comparison: {answer!r}')
    else:
        print('NOTE  cap path: no way of putting another file behind the path went through on this system; the '
              'identity comparison was not exercised')

    # the measurement: does WinVerifyTrust judge the handle or re-open the path?
    real = os.environ.get('MIE_REAL_SIGNED_FILE')
    candidates = [real] if real and os.path.isfile(real) else []
    if not candidates:
        from dexmond_mie import signature as ref
        roots = [os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), d)
                 for d in ('Windows Defender', 'PowerShell', 'dotnet', 'Microsoft Office', 'Common Files\\microsoft shared')]
        roots += [os.path.join(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'), 'Microsoft'),
                  os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')]
        looked = 0
        for top in roots:
            for folder, _, names in os.walk(top):
                if looked >= 1500 or len(candidates) >= 12:
                    break
                for name in sorted(names):
                    if looked >= 1500 or len(candidates) >= 12:
                        break
                    if not name.lower().endswith(('.exe', '.dll')):
                        continue
                    full = os.path.join(folder, name)
                    looked += 1
                    try:
                        if os.path.getsize(full) > 4 * 1024 * 1024:
                            continue
                        with open(full, 'rb') as f:
                            if ref.precheck_data(f.read())[0] == 'ok':      # it carries an embedded signature
                                candidates.append(full)
                    except OSError:
                        continue
        print(f'HANDLE  looked at {looked} system programs; {len(candidates)} carry an embedded signature'
              + ('' if candidates else ': NONE FOUND'))
    chosen = None
    for full in candidates:
        with open(full, 'rb') as f:
            data = f.read()
        baseline, _ = run(data, f'real file {os.path.basename(full)}, untouched', [])
        reason = (baseline or {}).get('second_check_reason') or ''
        if baseline is not None and reason and not any(word in reason for word in not_accepted):
            chosen = (full, data, reason)
            break
    if chosen is None:
        print('NOT DETERMINED  whether WinVerifyTrust judges the handle or re-opens the path: no program with an embedded '
              'signature that WinVerifyTrust accepts was found here (set MIE_REAL_SIGNED_FILE)')
        return failures
    full, data, reason = chosen
    print(f'HANDLE  measuring with a private copy of {full} (sha256 {hashlib.sha256(data).hexdigest()}); untouched, '
          f'WinVerifyTrust accepted it (second check went on to: {reason!r})')
    after, outcome = run(data, 'real file, an unsigned file put behind its path', [(SWAP, rename_away_and_put_another)])
    if after is None or outcome.get(SWAP) != 'went through':
        print('NOT DETERMINED  whether WinVerifyTrust judges the handle or re-opens the path: putting another file '
              'behind the real file\'s copy did not go through')
        return failures
    identity = after.get('path_identity_after_check')
    if identity not in ('different', 'path gone'):
        failures.append(f'cap path: another file behind the real copy\'s path was not caught by the identity comparison: {after!r}')
    reason_after = after.get('second_check_reason') or ''
    if any(word in reason_after for word in not_accepted):
        print(f'MEASURED: WinVerifyTrust RE-OPENED THE PATH. With the signed original still open and an UNSIGNED file '
              f'behind its name, its answer became {reason_after!r}. Identity comparison after the check: {identity!r}.')
    else:
        print(f'MEASURED: WinVerifyTrust JUDGED THE OPEN HANDLE. With an UNSIGNED file behind the name, its answer is '
              f'still the one for the signed original ({reason_after!r}). Identity comparison after the check: {identity!r}.')
    return failures


PROFILE_SWITCHES = ('D-13 verify_every_entry', 'D-17 accept_unread_fields', 'D-19 signer_by_second_lookup',
                    'D-20 accept_long_lengths', 'D-21 accept_md5', 'D-22 accept_malformed_page_hashes',
                    'D-23 accept_leftovers', 'require_second_check')


def options_default_part(defaulted, settings_of, shipped, named, cap_of):
    """MIE-R1 (B-4573): signature::Options left at its defaults is the shipped profile, and the
    engine's adapter (mie::AuthenticodeSignatureVerifier) built from it never grants the cap when
    the second check disagrees. The probe mode 'options-default' sets no switch; it runs every
    named case through the adapter and also prints the walker's answer and the second check's,
    the latter asked as the adapter asks it (no file handle)."""
    hard = []
    print('--- MIE-R1: Options left at their defaults, through the engine\'s adapter ---')
    got, want = settings_of.get('options-default'), settings_of.get('shipped')
    if got is None or want is None or got.get('adapter_used') is not True:
        hard.append(f'MIE-R1: settings line missing (options-default {got!r}, shipped {want!r})')
    else:
        for key in PROFILE_SWITCHES:
            same = got.get(key) == want.get(key)
            print(f"{'PASS' if same else 'FAIL'}  MIE-R1 default {key} = {got.get(key)}; shipped {want.get(key)}")
            if not same:
                hard.append(f'MIE-R1: the default of {key} is {got.get(key)}, the shipped profile has {want.get(key)}')
        if got.get('require_second_check') is not True:
            hard.append(f"MIE-R1: require_second_check defaults to {got.get('require_second_check')}")
    missing = sorted(n for n in named if n not in defaulted)
    if missing:
        hard.append(f'MIE-R1: no options-default answer for {missing}')
    refused, kept = [], []
    for name in sorted(n for n in named if n in defaulted):
        line = defaulted[name]
        walker_cap = cap_of(line)
        agrees = line.get('second_check') is True
        adapter_cap = line.get('adapter_status') == 'valid' and line.get('adapter_publisher_allowed') is True
        if adapter_cap != (walker_cap and agrees):
            hard.append(f'MIE-R1: {name}: adapter cap {adapter_cap}, walker cap {walker_cap}, second check '
                        f"{line.get('second_check')} ({line.get('second_check_reason')!r})")
        if walker_cap and not agrees:
            refused.append(name)
            print(f"PASS  MIE-R1 {name}: walker cap True, second check disagrees "
                  f"({line.get('second_check_reason')!r}); adapter cap {adapter_cap}")
        if adapter_cap:
            kept.append(name)
        # Without Windows, the handle the shipped run passes is not used: the end result must match.
        if sys.platform != 'win32' and adapter_cap != cap_of(shipped.get(name), with_second_check=True):
            hard.append(f'MIE-R1: {name}: adapter cap {adapter_cap}, shipped probe cap '
                        f'{cap_of(shipped.get(name), with_second_check=True)}')
    print(f'MIE-R1: {len(refused)} named cases with the walker\'s cap and a disagreeing second check, all refused '
          f'by the adapter; {len(kept)} keep the cap')
    if not refused:
        if sys.platform == 'win32':
            # no file handle reaches WinVerifyTrust from the adapter, so every walker cap must be refused here
            hard.append('MIE-R1: no named case shows the adapter refusing a walker cap on Windows')
        else:
            print('NOT SHOWN  MIE-R1 on this platform: no named case has the walker\'s cap with a disagreeing '
                  'second check (the Windows job shows it)')
    return hard


def d24_part(signed_pe, tmp, roots_path, pinned, policy_path):
    """D-24 (reviewer's T-2): with the test root and policy, the ENGINE in-process (mie-parity-run,
    stage 1 table, its switches as the worker takes them) caps a test-signed allowed program, and a
    zip holding it shows its member's cap (a zero-weight "signature_cap" finding naming the member).
    Linux: both REQUIRED (the second check works on the bytes). Windows: printed only; an archive
    member never gets the cap there (no handle), shown through the installed worker."""
    hard = []
    print('--- D-24: the cap of an archive member, through the engine in-process ---')
    if not PARITY_RUN:
        # The ctest registration of a build with the rules engine always passes it; a direct call
        # (the signature-recipe job) does not, and that is not this case's evidence.
        print('NOT RUN  D-24 Linux half: mie-parity-run not given (not the ctest run of a rules build)')
        return hard
    corpus = os.path.join(tmp, 'd24')
    os.mkdir(corpus)
    with open(os.path.join(corpus, 'signed.exe'), 'wb') as f:
        f.write(signed_pe)
    with zipfile.ZipFile(os.path.join(corpus, 'member.zip'), 'w', zipfile.ZIP_STORED) as z:
        z.writestr('signed.exe', signed_pe)
    out, details = os.path.join(tmp, 'd24.jsonl'), os.path.join(tmp, 'd24.details.jsonl')
    data = os.path.join(REPO, 'engine', 'data')
    done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details,
                           '--rules', os.path.join(data, 'rules-stage1'),
                           '--reputation', os.path.join(REPO, 'data', 'reputation.json'),
                           '--scoring', os.path.join(data, 'scoring.stage1.json'),
                           '--signature-roots', roots_path, '--signature-pin', pinned,
                           '--signature-policy', policy_path], capture_output=True, timeout=600)
    if done.returncode != 0:
        return [f'D-24: mie-parity-run failed ({done.returncode}): {done.stderr[-400:]!r}']
    with open(details, encoding='utf-8') as f:
        lines = {json.loads(x)['path']: json.loads(x) for x in f if x.strip()}
    def caps(name):
        return [f['description'] for f in (lines.get(name) or {}).get('findings', []) if f['category'] == 'signature_cap']
    own, member = caps('signed.exe'), caps('member.zip')
    print(f"D-24 {'Linux' if os.name != 'nt' else 'Windows'}: signed.exe cap findings {own}; member.zip {member}")
    if os.name != 'nt':
        ok = len(own) == 1 and len(member) == 1 and member[0].startswith('Archive member signed.exe: ')
        print(f"{'PASS' if ok else 'FAIL'}  D-24 Linux half: the program and the archive member are capped")
        if not ok:
            hard.append(f'D-24: Linux cap of the program {own!r}, of the member {member!r}')
    return hard


def d12_noise(size):
    """Fixed high-entropy bytes (a SHA-256 chain), about 8 bits per byte."""
    out, block = bytearray(), b'MIE D-12 test'
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def cert_table_alignment_padding(pe):
    """Exact 8-byte zero alignment padding bytes outside the DER spans of `pe`'s certificate table.
    Each WIN_CERTIFICATE entry is padded to an 8-byte boundary with 0..7 zero bytes; pe_reader
    excludes only each entry's [pos, pos + 8 + der_len] DER span from overlay entropy."""
    offset, size = struct.unpack_from('<II', pe, layout(pe)[1])
    pos, end, pad = offset, offset + size, 0
    while pos + 8 <= end:
        dw_length = struct.unpack_from('<I', pe, pos)[0]
        aligned = (dw_length + 7) & ~7
        pad += min(pos + aligned, end) - (pos + dw_length)
        pos += aligned
    return pad


def d12_part(signed_pe, tmp, roots_path, pinned, policy_path):
    """D-12 (design N-1): the certificate table is left out of the overlay entropy only when the
    signature over it was verified. Files: `signed` (8 KiB of high-entropy bytes after the section,
    then a test-signed table) and `tampered` (one of those bytes changed after signing: the table
    still LOOKS valid, the signature no longer verifies). The size in overlay_high_entropy's text is
    the measured overlay:
      stage 1                 signed 8192 (cut; Linux REQUIRED, Windows printed: WinVerifyTrust
                              does not know the test root, so no cut there); tampered = whole overlay
      stage 1 with D-12 off   tampered 8192 (the reference's "looks valid" cut: the gap D-12 closes)
      parity                  no overlay finding (D-14 off)."""
    hard = []
    print('--- D-12: certificate bytes left out of the overlay entropy only when verified ---')
    if not PARITY_RUN or signed_pe is None:
        print('NOT RUN  D-12: mie-parity-run not given (not the ctest run of a rules build)')
        return hard
    tampered = bytearray(signed_pe)
    tampered[0x400 + 100] ^= 0xFF
    corpus = os.path.join(tmp, 'd12')
    os.mkdir(corpus)
    for name, data in (('signed.exe', signed_pe), ('tampered.exe', bytes(tampered))):
        with open(os.path.join(corpus, name), 'wb') as f:
            f.write(data)
    whole = len(signed_pe) - 0x400
    data_dir = os.path.join(REPO, 'engine', 'data')
    with open(os.path.join(data_dir, 'scoring.stage1.json'), encoding='utf-8') as f:
        without_d12 = json.load(f)
    without_d12['switches']['d12_verified_certificate_only'] = False
    without_path = os.path.join(tmp, 'scoring.stage1-without-d12.json')
    with open(without_path, 'w', encoding='utf-8') as f:
        json.dump(without_d12, f)
    sizes = {}
    for label, table, rules in (('stage1', os.path.join(data_dir, 'scoring.stage1.json'), 'rules-stage1'),
                                ('without_d12', without_path, 'rules-stage1'),
                                ('parity', os.path.join(data_dir, 'scoring.reference.json'), None)):
        rules_dir = os.path.join(data_dir, rules) if rules else os.path.join(REPO, 'rules')
        out, details = os.path.join(tmp, f'd12-{label}.jsonl'), os.path.join(tmp, f'd12-{label}.details.jsonl')
        done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules_dir,
                               '--reputation', os.path.join(REPO, 'data', 'reputation.json'), '--scoring', table,
                               '--signature-roots', roots_path, '--signature-pin', pinned,
                               '--signature-policy', policy_path], capture_output=True, timeout=900)
        if done.returncode != 0:
            return [f'D-12: mie-parity-run ({label}) failed: {done.stderr[-400:]!r}']
        with open(details, encoding='utf-8') as f:
            for line in f:
                if not line.strip():
                    continue
                record = json.loads(line)
                found = [x['description'] for x in record['findings'] if x['category'] == 'overlay_high_entropy']
                size = None
                if found:
                    size = int(found[0].split('PE overlay (', 1)[1].split(' bytes', 1)[0])
                sizes[(label, record['path'])] = size
    print(f'D-12 overlay sizes (whole overlay {whole}): {sizes}')
    cut = 8192 + cert_table_alignment_padding(signed_pe)
    required = [(('stage1', 'tampered.exe'), whole), (('without_d12', 'tampered.exe'), cut),
                (('parity', 'signed.exe'), None), (('parity', 'tampered.exe'), None)]
    if os.name != 'nt':
        required.append((('stage1', 'signed.exe'), cut))
    for key, want in required:
        ok = sizes.get(key) == want
        print(f"{'PASS' if ok else 'FAIL'}  D-12 {key[0]} {key[1]}: overlay measured {sizes.get(key)}, expected {want}")
        if not ok:
            hard.append(f'D-12 {key}: {sizes.get(key)} != {want}')
    return hard


def d13_part(two_entries, tmp, roots_path, pinned, policy_path):
    """D-13 (design N-2) through the release data: a table whose first entry verifies and whose second
    is signed under an untrusted root. Stage 1 verifies every entry: no cap, and (D-12) the table is
    not cut from the overlay entropy, so the whole overlay is measured; REQUIRED on every system.
    The parity table verifies the first entry only and has no second check: capped, REQUIRED. A
    stage 1 table with only D-13 off: capped and the table cut (8192), the gap D-13 closes (Linux
    REQUIRED, Windows printed: WinVerifyTrust does not know the test root)."""
    hard = []
    print('--- D-13: every certificate-table entry verified, through the release data ---')
    if not PARITY_RUN or two_entries is None:
        print('NOT RUN  D-13: mie-parity-run not given (not the ctest run of a rules build)')
        return hard
    corpus = os.path.join(tmp, 'd13')
    os.mkdir(corpus)
    with open(os.path.join(corpus, 'two_entries.exe'), 'wb') as f:
        f.write(two_entries)
    whole = len(two_entries) - 0x400
    data_dir = os.path.join(REPO, 'engine', 'data')
    with open(os.path.join(data_dir, 'scoring.stage1.json'), encoding='utf-8') as f:
        without_d13 = json.load(f)
    without_d13['switches']['signature']['verify_every_entry'] = False
    without_path = os.path.join(tmp, 'scoring.stage1-without-d13.json')
    with open(without_path, 'w', encoding='utf-8') as f:
        json.dump(without_d13, f)
    seen = {}
    for label, table, rules_dir in (
            ('stage1', os.path.join(data_dir, 'scoring.stage1.json'), os.path.join(data_dir, 'rules-stage1')),
            ('without_d13', without_path, os.path.join(data_dir, 'rules-stage1')),
            ('parity', os.path.join(data_dir, 'scoring.reference.json'), os.path.join(REPO, 'rules'))):
        out, details = os.path.join(tmp, f'd13-{label}.jsonl'), os.path.join(tmp, f'd13-{label}.details.jsonl')
        done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules_dir,
                               '--reputation', os.path.join(REPO, 'data', 'reputation.json'), '--scoring', table,
                               '--signature-roots', roots_path, '--signature-pin', pinned,
                               '--signature-policy', policy_path], capture_output=True, timeout=900)
        if done.returncode != 0:
            return [f'D-13: mie-parity-run ({label}) failed: {done.stderr[-400:]!r}']
        with open(details, encoding='utf-8') as f:
            record = json.loads(next(x for x in f if x.strip()))
        found = [x['description'] for x in record['findings'] if x['category'] == 'overlay_high_entropy']
        size = int(found[0].split('PE overlay (', 1)[1].split(' bytes', 1)[0]) if found else None
        seen[label] = (any(x['category'] == 'signature_cap' for x in record['findings']), size)
    print(f'D-13 (cap, overlay measured; whole overlay {whole}): {seen}')
    cut = 8192 + cert_table_alignment_padding(two_entries)
    required = [('stage1', (False, whole)), ('parity', (True, None))]
    if os.name != 'nt':
        required.append(('without_d13', (True, cut)))
    for label, want in required:
        ok = seen.get(label) == want
        print(f"{'PASS' if ok else 'FAIL'}  D-13 {label}: (cap, overlay measured) {seen.get(label)}, expected {want}")
        if not ok:
            hard.append(f'D-13 {label}: {seen.get(label)} != {want}')
    return hard


def d5_big_part(big, tmp, roots_path, pinned, policy_path):
    """D-5 (reviewer's §25.2): a test-signed allowed program of over 32 MiB is checked and capped by
    the engine with the stage 1 table, and not checked with the parity table (the reference's skip).
    Linux: REQUIRED. Windows: printed (WinVerifyTrust does not know the test root)."""
    hard = []
    print('--- D-5: the signature check of a file over 32 MiB ---')
    if not PARITY_RUN or big is None:
        print('NOT RUN  D-5 large signed file: mie-parity-run not given (not the ctest run of a rules build)')
        return hard
    corpus = os.path.join(tmp, 'd5big')
    os.mkdir(corpus)
    with open(os.path.join(corpus, 'big.exe'), 'wb') as f:
        f.write(big)
    data = os.path.join(REPO, 'engine', 'data')
    caps = {}
    for label, table, rules in (('stage1', 'scoring.stage1.json', os.path.join(data, 'rules-stage1')),
                                ('parity', 'scoring.reference.json', os.path.join(REPO, 'rules'))):
        out, details = os.path.join(tmp, f'd5-{label}.jsonl'), os.path.join(tmp, f'd5-{label}.details.jsonl')
        done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules,
                               '--reputation', os.path.join(REPO, 'data', 'reputation.json'),
                               '--scoring', os.path.join(data, table), '--signature-roots', roots_path,
                               '--signature-pin', pinned, '--signature-policy', policy_path],
                              capture_output=True, timeout=900)
        if done.returncode != 0:
            return [f'D-5 large signed file: mie-parity-run ({label}) failed: {done.stderr[-400:]!r}']
        with open(details, encoding='utf-8') as f:
            line = json.loads(next(x for x in f if x.strip()))
        caps[label] = any(x['category'] == 'signature_cap' for x in line['findings'])
    print(f"D-5 large signed file ({len(big)} bytes): capped in stage 1 {caps['stage1']}, in parity {caps['parity']}")
    if os.name != 'nt':
        ok = caps['stage1'] and not caps['parity']
        print(f"{'PASS' if ok else 'FAIL'}  D-5: a signed file over 32 MiB is checked and capped in stage 1 only")
        if not ok:
            hard.append(f'D-5 large signed file: caps {caps}')
    return hard


def main():
    from dexmond_mie import signature as ref
    cases, variants, roots_pem, policy, mutations = build_cases()
    hard, soft, classes = [], 0, 0
    # On Windows the reference engine keeps an executable it scanned open (the reference defect
    # recorded in run 45111353109), so the folder cannot always be removed at the end; that
    # must not turn the comparison into a failure.
    with tempfile.TemporaryDirectory(prefix='mie-sig-', ignore_cleanup_errors=True) as tmp:
        roots_path = os.path.join(tmp, 'test_roots.pem')
        with open(roots_path, 'wb') as f:
            f.write(roots_pem)
        pinned = hashlib.sha256(roots_pem).hexdigest()
        policy_path = os.path.join(tmp, 'policy.json')
        with open(policy_path, 'w', encoding='utf-8') as f:
            json.dump(policy, f)
        loaded_policy = ref.load_policy(policy_path)
        files = os.path.join(tmp, 'files')
        os.mkdir(files)
        named = {name for name, _, _, _ in cases}
        expected = {name: (status, cap) for name, _, status, cap in cases}
        inputs = [(name, data) for name, data, _, _ in cases] + variants
        for name, data in inputs:
            with open(os.path.join(files, name + '.bin'), 'wb') as f:
                f.write(data)

        done = subprocess.run([PROBE, roots_path, pinned, policy_path, files, 'parity'], capture_output=True, timeout=1800)
        if done.returncode != 0:
            print('FAIL  the probe ended with code', done.returncode, done.stderr.decode('utf-8', 'replace')[-2000:])
            return 1
        cpp = {}
        for raw in done.stdout.split(b'\n'):
            if raw.strip():
                line = json.loads(raw.decode('ascii'))
                if line.get('record') == 'settings':
                    print('SETTINGS (parity comparison):', json.dumps(line, sort_keys=True))
                else:
                    cpp[line['file'][:-4]] = line

        counts = {}
        for name, data in inputs:
            r = reference_result(ref, data, roots_path, pinned, loaded_policy)
            c = cpp.get(name)
            if c is None:
                hard.append(f'{name}: no line from the probe')
                continue
            r_cap = r.get('status') == 'valid' and r.get('publisher_allowed') is True
            c_cap = c['status'] == 'valid' and c['publisher_allowed'] is True
            counts[r['status']] = counts.get(r['status'], 0) + 1
            problems = []
            if name in named:
                want_status, want_cap = expected[name]
                if want_status is not None and r['status'] != want_status:
                    problems.append(f"the REFERENCE gives {r['status']!r} ({r['detail']!r}), the case expects {want_status!r}")
                if want_cap is not None and r_cap != want_cap:
                    problems.append(f'the REFERENCE gives cap {r_cap}, the case expects {want_cap}')
            if r_cap != c_cap:
                problems.append(f'cap: reference {r_cap}, C++ {c_cap}')
            if r['status'] != c['status']:
                both_no_cap = {r['status'], c['status']} == {'invalid', 'unavailable'}
                if both_no_cap and (name not in named or name.startswith('leftover_')):
                    soft += 1
                    print(f"NOTE  {name}: reference {r['status']} ({r['detail'][:120]!r}), C++ {c['status']} "
                          f"({c['detail'][:120]!r})")
                else:
                    problems.append(f"status: reference {r['status']!r} ({r['detail']!r}), C++ {c['status']!r} ({c['detail']!r})")
            else:
                for key in ('publisher', 'publisher_allowed', 'issuer', 'issuer_spki_sha256', 'timestamp'):
                    if r.get(key) != c.get(key):
                        problems.append(f'{key}: reference {r.get(key)!r}, C++ {c.get(key)!r}')
                if own_text(r['detail']):
                    if r['detail'] != c['detail']:
                        problems.append(f"detail: reference {r['detail']!r}, C++ {c['detail']!r}")
                elif 'not valid at' in r['detail']:
                    if r['detail'].split('(')[0] != c['detail'].split('(')[0]:
                        problems.append(f"detail: reference {r['detail']!r}, C++ {c['detail']!r}")
                elif error_class(r['detail']) != c['error_class']:
                    classes += 1
                    print(f"CLASS {name}: reference {r['detail'][:160]!r}, C++ {c['detail'][:160]!r}")
            if problems and name in mutations:
                print(f'MUTATION {name}: {mutations[name]}')
            for problem in problems:
                hard.append(f'{name}: {problem}')
            if name in named:
                print(f"{'FAIL' if problems else 'PASS'}  {name}: reference {r['status']} cap={r_cap} "
                      f"{r['detail'][:110]!r}")

        # store states: unprovisioned, missing, wrong hash (the probe is run again for each)
        good_only = os.path.join(tmp, 'one')
        os.mkdir(good_only)
        good_data = dict(inputs)['valid_sha256']
        with open(os.path.join(good_only, 'valid_sha256.bin'), 'wb') as f:
            f.write(good_data)
        for label, store, pin in (('store not provisioned', roots_path, None),
                                  ('store missing', os.path.join(tmp, 'absent.pem'), pinned),
                                  ('store hash wrong', roots_path, '0' * 64)):
            r = ref.verify_portable('unused', store_path=store, pinned_sha256=pin, data=good_data,
                                    policy=loaded_policy, timeout=120.0)
            done = subprocess.run([PROBE, store, pin or '-', policy_path, good_only, 'parity'], capture_output=True, timeout=300)
            answers = [json.loads(x.decode('ascii')) for x in done.stdout.split(b'\n') if x.strip()] if done.returncode == 0 else []
            c = next((x for x in answers if 'file' in x), {})
            same_text = r['detail'] == c.get('detail') or label == 'store missing'  # the OS error text differs
            ok = r['status'] == 'unavailable' and c.get('status') == 'unavailable' and same_text
            print(f"{'PASS' if ok else 'FAIL'}  {label}: reference {r['status']} {r['detail']!r}, "
                  f"C++ {c.get('status')} {c.get('detail')!r}")
            if not ok:
                hard.append(f'{label}: reference {r!r}, C++ {c!r}')

        hard.extend(engine_part(ref, dict(inputs), tmp, roots_path, pinned, loaded_policy))

        # SG-1 in the SHIPPED setting (strict fields, the verified certificate is the signer, second
        # check on): the allowed publisher's name must never get the cap from another key's signature.
        twins = os.path.join(tmp, 'twins')
        os.mkdir(twins)
        stamp_twins = [f'stamp_same_serial_{order}_first_{kind}' for order in ('proper', 'real')
                       for kind in ('rfc3161', 'authenticode')]
        stamp_pairs = [f'stamp_two_suitable_{order}_first_{kind}' for order in ('other', 'real')
                       for kind in ('rfc3161', 'authenticode')]
        for name in sorted(named):          # ALL named cases
            with open(os.path.join(twins, name + '.bin'), 'wb') as f:
                f.write(dict(inputs)[name])

        settings_of = {}

        def probe_mode(mode):
            done = subprocess.run([PROBE, roots_path, pinned, policy_path, twins, mode], capture_output=True, timeout=900)
            if done.returncode != 0:
                hard.append(f'probe mode {mode}: exit code {done.returncode}')
            out = {}
            for raw in done.stdout.split(b'\n'):
                if raw.strip():
                    line = json.loads(raw.decode('ascii'))
                    if line.get('record') == 'settings':
                        print(f'SETTINGS ({mode}):', json.dumps(line, sort_keys=True))
                        settings_of[mode] = line
                    else:
                        out[line['file'][:-4]] = line
            return out

        def cap_of(line, with_second_check=False):
            cap = line is not None and line['status'] == 'valid' and line['publisher_allowed'] is True
            return cap and (not with_second_check or line.get('second_check') is True)

        shipped = probe_mode('shipped')
        single = {d: probe_mode('strict-' + d) for d in ('d13', 'd17', 'd19', 'd20', 'd21', 'd22', 'd23')}
        names_of = {'d13': 'D-13 every entry verified', 'd17': 'D-17 strict fields', 'd19': 'D-19 verified certificate',
                    'd20': 'D-20 strict lengths', 'd21': 'D-21 MD5 refused',
                    'd22': 'D-22 well-formed page hashes only', 'd23': 'D-23 no leftover bytes'}
        print('--- every named case in the shipped setting (strict switches, second check on) ---')
        kept, lost = 0, {}
        for name in sorted(named):
            p_line, s_line = cpp.get(name), shipped.get(name)
            p_cap, s_walker, s_cap = cap_of(p_line), cap_of(s_line), cap_of(s_line, True)
            second = 'not asked' if s_line is None or s_line.get('second_check') is None else (
                'agrees' if s_line['second_check'] else f"DISAGREES ({s_line.get('second_check_reason')})")
            why = ''
            if p_cap and s_cap:
                kept += 1
            elif p_cap:
                if s_walker:
                    no_handle = 'no open file handle' in (s_line.get('second_check_reason') or '')
                    why = ('second check has no file handle (Windows, handle not passed yet)' if no_handle
                           else 'second check disagrees')
                else:
                    alone = [names_of[d] for d in single if not cap_of(single[d].get(name))]
                    # A further certificate-table entry is only verified with D-13 on, so a cap lost
                    # on such an entry is lost to D-13 together with the rule that refuses it.
                    together = ('D-13 together with D-21/D-22' if name.startswith('second_entry_')
                                else 'two or more differences together')
                    why = ' + '.join(alone) if alone else f'{together} (no single strict-* mode loses it)'
                lost[why] = lost.get(why, 0) + 1
            print(f"SHIPPED {name}: parity {None if p_line is None else p_line['status']} cap={p_cap}; shipped walker "
                  f"{None if s_line is None else s_line['status']} cap={s_walker}; second check {second}; "
                  f"FINAL cap={s_cap}"
                  + (f'; cap lost to: {why}' if why else ''))
            if s_cap and not p_cap:
                # One known kind (reviewer's ruling on run 45132119984, numbered under D-19): two
                # suitable time-stamping certificates with one issuer name and serial, the one that
                # did NOT make the time-stamp placed first. The reference judges that first one and
                # refuses; the strict setting judges the one that verified and accepts. It is
                # counted on the corpus (expected 0). Any other case is a failure of this test.
                if name in GRANTS_BY_D19_STAMP_ORDER:
                    print(f'KNOWN  {name}: the shipped setting grants a cap that parity does not '
                          f'(D-19, time-stamp certificate order)')
                else:
                    hard.append(f'{name}: the shipped setting grants a cap that parity does not: {s_line!r}')
        disagreements = [(n, shipped[n].get('second_check_reason')) for n in sorted(named)
                         if n in shipped and shipped[n]['status'] == 'valid' and shipped[n].get('second_check') is False]
        print(f'--- second check DISAGREES with a walker that said valid: {len(disagreements)} case(s) ---')
        for n, reason in disagreements:
            print(f"DISAGREE {n}: walker valid, publisher {shipped[n].get('publisher')!r}, allowed "
                  f"{shipped[n].get('publisher_allowed')}; second check: {reason}")
        hard.extend(handle_test(dict(inputs), tmp, roots_path, pinned, policy_path))
        print(f'shipped setting: of the named cases valid with cap in parity, {kept} keep the cap, '
              f'{sum(lost.values())} lose it: {json.dumps(lost, sort_keys=True)}')
        for name in ('same_serial_allowed_name_first', 'same_serial_real_signer_first'):
            c = shipped.get(name)
            r = reference_result(ref, dict(inputs)[name], roots_path, pinned, loaded_policy)
            r_cap = r.get('status') == 'valid' and r.get('publisher_allowed') is True
            safe = (c is not None and not (c['status'] == 'valid' and c['publisher_allowed'] is True)
                    and c.get('publisher') != 'Test Publisher')
            print(f"{'PASS' if safe else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']} "
                  f"publisher {None if c is None else c.get('publisher')!r} allowed "
                  f"{None if c is None else c.get('publisher_allowed')}; the REFERENCE gives {r['status']} "
                  f"publisher {r.get('publisher')!r} cap {r_cap}")
            if not safe:
                hard.append(f'{name}: the shipped setting names or caps the allowed publisher: {c!r}')
        for name in stamp_twins:   # the expired leaf must stay not valid: the timestamp's time is not accepted
            c = shipped.get(name)
            r = reference_result(ref, dict(inputs)[name], roots_path, pinned, loaded_policy)
            safe = c is not None and c['status'] != 'valid'
            print(f"{'PASS' if safe else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']} "
                  f"({None if c is None else c['detail'][:100]!r}); the REFERENCE gives {r['status']} "
                  f"timestamp {r.get('timestamp')!r} ({r['detail'][:100]!r})")
            if not safe:
                hard.append(f'{name}: the shipped setting accepts the timestamp of a certificate that did not make it: {c!r}')
        # SG-4 (D-23): the shipped setting refuses bytes after the last element, and says so
        for name in sorted(n for n in named if n.startswith('leftover_')):
            c = shipped.get(name)
            refused = c is not None and c['status'] != 'valid' and 'left over' in c['detail']
            print(f"{'PASS' if refused else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']} "
                  f"({None if c is None else c['detail'][:110]!r}); parity {cpp[name]['status']} cap={cap_of(cpp[name])}")
            if not refused:
                hard.append(f'{name}: the shipped setting does not refuse leftover bytes with the reason: {c!r}')
        # SG-2 (D-21) and SG-3 (D-22): the shipped setting gives no cap and says why
        for name, word in (('digest_md5', 'MD5'), ('page_hashes_cut', 'page-hash'),
                           ('page_hashes_offset_repeated', 'page-hash'), ('page_hashes_two_tables', 'page-hash'),
                           ('second_entry_md5', 'MD5'), ('second_entry_page_hashes_cut', 'page-hash')):
            c = shipped.get(name)
            if name not in named:
                print(f'NOT RUN  shipped setting, {name}: the case could not be built here')
                continue
            refused = c is not None and c['status'] == 'invalid' and word in c['detail']
            print(f"{'PASS' if refused else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']} "
                  f"({None if c is None else c['detail'][:110]!r}); parity {cpp[name]['status']} cap={cap_of(cpp[name])}")
            if not refused:
                hard.append(f'{name}: the shipped setting does not refuse it with the reason: {c!r}')
        for name in ('stamp_md5_rfc3161', 'stamp_md5_authenticode'):   # expired leaf, MD5 time-stamp: time not trusted
            if name in named:
                c = shipped.get(name)
                safe = c is not None and c['status'] != 'valid'
                print(f"{'PASS' if safe else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']}; "
                      f"parity {cpp[name]['status']} cap={cap_of(cpp[name])}")
                if not safe:
                    hard.append(f'{name}: the shipped setting trusts an MD5 time-stamp: {c!r}')
        c = shipped.get('page_hashes_right')
        still = c is not None and c['status'] == 'valid'
        print(f"{'PASS' if still else 'FAIL'}  shipped setting, page_hashes_right: a well-formed table stays valid: "
              f"{None if c is None else c['status']} ({None if c is None else c['detail'][:110]!r})")
        if not still:
            hard.append(f'page_hashes_right: the shipped setting refuses a well-formed page-hash table: {c!r}')
        digests = {}
        for name in sorted(named):
            line = cpp.get(name) or {}
            key = f"file {line.get('file_digest') or '-'} / signer {line.get('signer_digest') or '-'} / " \
                  f"time-stamp {line.get('countersigner_digest') or '-'}"
            digests[key] = digests.get(key, 0) + 1
        print('digest algorithms over the named cases (parity run):', json.dumps(digests, sort_keys=True))
        for name in stamp_pairs:   # the certificate that verified the time-stamp is judged: the time is accepted
            c = shipped.get(name)
            r = reference_result(ref, dict(inputs)[name], roots_path, pinned, loaded_policy)
            right = c is not None and c['status'] == 'valid' and c.get('timestamp') is not None
            print(f"{'PASS' if right else 'FAIL'}  shipped setting, {name}: C++ {None if c is None else c['status']} "
                  f"timestamp {None if c is None else c.get('timestamp')!r} "
                  f"({None if c is None else c['detail'][:90]!r}); the REFERENCE gives {r['status']} "
                  f"timestamp {r.get('timestamp')!r} ({r['detail'][:90]!r})")
            if not right:
                hard.append(f'{name}: the shipped setting did not judge the certificate that made the time-stamp: {c!r}')
        c = shipped.get('valid_sha256') or {}
        print(f"NOTE  shipped setting, valid_sha256: status {c.get('status')} allowed {c.get('publisher_allowed')} "
              f"second check {c.get('second_check')} ({c.get('second_check_reason')!r})")
        defaulted = probe_mode('options-default')
        hard.extend(options_default_part(defaulted, settings_of, shipped, named, cap_of))
        # SC-L1: on EVERY platform, a real refusal by the second check of a walker cap: the chain
        # ends in a pinned root whose validity has ended (named case expired_pinned_root).
        s_line, d_line = shipped.get('expired_pinned_root'), defaulted.get('expired_pinned_root')
        walker_cap = cap_of(s_line)
        second = None if s_line is None else s_line.get('second_check')
        adapter_cap = d_line is not None and d_line.get('adapter_status') == 'valid' and \
            d_line.get('adapter_publisher_allowed') is True
        shown = walker_cap and second is False and d_line is not None and adapter_cap is False
        print(f"{'PASS' if shown else 'FAIL'}  SC-L1 expired_pinned_root: walker cap {walker_cap}, second check "
              f"{second} ({None if s_line is None else s_line.get('second_check_reason')!r}), adapter cap "
              f"{adapter_cap}")
        if not shown:
            hard.append(f'SC-L1: expired_pinned_root does not show a walker cap refused by the second check: '
                        f'shipped {s_line!r}, options-default {d_line!r}')
        # SC-L1-C1: the control. Off Windows the same signed() construction over the unexpired root
        # must AGREE, so the refusal above comes from the one difference (the root's dates) and not
        # from a second check that refuses everything. (On Windows WinVerifyTrust refuses both: the
        # throwaway roots are not in the system store.)
        if sys.platform != 'win32':
            c_line = shipped.get('valid_sha256')
            control = cap_of(c_line) and c_line.get('second_check') is True
            print(f"{'PASS' if control else 'FAIL'}  SC-L1 control valid_sha256: walker cap {cap_of(c_line)}, "
                  f"second check {None if c_line is None else c_line.get('second_check')} "
                  f"({None if c_line is None else c_line.get('second_check_reason')!r})")
            if not control:
                hard.append(f'SC-L1: the control valid_sha256 does not keep the cap with an agreeing second check: '
                            f'{c_line!r}')
        hard.extend(d24_part(dict(inputs)['valid_sha256'], tmp, roots_path, pinned, policy_path))
        hard.extend(d5_big_part(EXTRA.get('big_signed'), tmp, roots_path, pinned, policy_path))
        hard.extend(d12_part(EXTRA.get('d12_signed'), tmp, roots_path, pinned, policy_path))
        hard.extend(d13_part(EXTRA.get('d13_two_entries'), tmp, roots_path, pinned, policy_path))

    print(f'seed {SEED}; named cases {len(cases)}; damaged variants {len(variants)}')
    print('reference statuses over all inputs:', json.dumps(counts, sort_keys=True))
    print(f'hard differences: {len(hard)}')
    for line in hard:
        print('  DIFF', line)
    print(f'invalid/unavailable differences on damaged variants (both no cap): {soft}')
    print(f'exception-class differences (same status): {classes}')
    print('signature_parity:', 'FAIL' if hard else 'PASS')
    return 1 if hard else 0


if __name__ == '__main__':
    sys.exit(main())
