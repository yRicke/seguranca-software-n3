"""Leitura e verificação de CMS SignedData (PKCS#7) embutido em um PDF.

Estrutura (RFC 5652) que a assinatura ``adbe.pkcs7.detached`` carrega:

    ContentInfo
      └─ SignedData
           ├─ certificates        -> certificado do assinante (+ cadeia)
           └─ signerInfos
                └─ SignerInfo
                     ├─ signedAttrs   (contentType, signingTime, messageDigest)
                     ├─ signatureAlgorithm
                     └─ signature     -> assinatura RSA/ECDSA sobre signedAttrs

Verificação em duas etapas (é isso que separa "documento alterado" de
"assinatura forjada"):

1. HASH:   hash(bytes do PDF cobertos pela ByteRange) == messageDigest
2. ASSIN.: verificação da assinatura sobre DER(signedAttrs) com a chave
           pública do certificado do assinante.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from . import der

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"
OID_MGF1 = "1.2.840.113549.1.1.8"

HASHES = {
    "1.3.14.3.2.26": ("SHA-1", hashes.SHA1),
    "2.16.840.1.101.3.4.2.4": ("SHA-224", hashes.SHA224),
    "2.16.840.1.101.3.4.2.1": ("SHA-256", hashes.SHA256),
    "2.16.840.1.101.3.4.2.2": ("SHA-384", hashes.SHA384),
    "2.16.840.1.101.3.4.2.3": ("SHA-512", hashes.SHA512),
}

SIG_NAMES = {
    "1.2.840.113549.1.1.1": "RSA (PKCS#1 v1.5)",
    "1.2.840.113549.1.1.5": "RSA (PKCS#1 v1.5)",
    "1.2.840.113549.1.1.11": "RSA (PKCS#1 v1.5)",
    "1.2.840.113549.1.1.12": "RSA (PKCS#1 v1.5)",
    "1.2.840.113549.1.1.13": "RSA (PKCS#1 v1.5)",
    "1.2.840.113549.1.1.14": "RSA (PKCS#1 v1.5)",
    OID_RSASSA_PSS: "RSA-PSS",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10045.4.1": "ECDSA",
    "1.2.840.10045.4.3.1": "ECDSA",
    "1.2.840.10045.4.3.2": "ECDSA",
    "1.2.840.10045.4.3.3": "ECDSA",
    "1.2.840.10045.4.3.4": "ECDSA",
}


class CmsError(ValueError):
    """CMS malformado ou não suportado."""


@dataclass
class SignerInfo:
    digest_oid: str
    digest_name: str
    sig_oid: str
    sig_name: str
    sig_params: Optional[der.Node]
    signature: bytes
    signed_attrs_der: Optional[bytes]     # já com a tag SET (0x31), como é assinado
    message_digest: Optional[bytes]
    content_type: Optional[str]
    signing_time: Optional[datetime]
    sid_issuer_der: Optional[bytes]
    sid_serial: Optional[int]
    sid_ski: Optional[bytes]
    has_unsigned_attrs: bool = False


@dataclass
class Cms:
    certificates: List[x509.Certificate] = field(default_factory=list)
    signers: List[SignerInfo] = field(default_factory=list)


def parse_cms(blob: bytes) -> Cms:
    try:
        root, _ = der.parse(blob)
        if not root.is_(der.UNIVERSAL, der.T_SEQUENCE):
            raise CmsError("ContentInfo não é uma SEQUENCE")
        oid_node, explicit = root.children[0], root.children[1]
        if oid_node.as_oid() != OID_SIGNED_DATA:
            raise CmsError("ContentInfo não é SignedData")
        signed_data = explicit.children[0]
        parts = signed_data.children
        cms = Cms()
        for node in parts[3:-1]:
            if node.is_(der.CONTEXT, 0):  # certificates [0] IMPLICIT
                for c in node.children:
                    if c.is_(der.UNIVERSAL, der.T_SEQUENCE):
                        try:
                            cms.certificates.append(x509.load_der_x509_certificate(c.raw))
                        except ValueError:
                            pass
        signer_infos = parts[-1]
        if not signer_infos.is_(der.UNIVERSAL, der.T_SET):
            raise CmsError("signerInfos ausente")
        for si in signer_infos.children:
            cms.signers.append(_parse_signer_info(si))
        if not cms.signers:
            raise CmsError("nenhum SignerInfo encontrado")
        return cms
    except (der.DerError, IndexError) as exc:
        raise CmsError(f"estrutura CMS inválida: {exc}") from exc


def _parse_signer_info(si: der.Node) -> SignerInfo:
    ch = si.children
    idx = 1
    sid = ch[idx]
    idx += 1
    issuer_der = serial = ski = None
    if sid.is_(der.UNIVERSAL, der.T_SEQUENCE):
        issuer_der = sid.children[0].raw
        serial = sid.children[1].as_int()
    elif sid.is_(der.CONTEXT, 0):
        ski = sid.octets()
    digest_oid = ch[idx].children[0].as_oid()
    idx += 1

    signed_attrs_der = None
    message_digest = content_type = signing_time = None
    if ch[idx].is_(der.CONTEXT, 0):
        node = ch[idx]
        # Na assinatura, a tag [0] IMPLICIT é substituída pela tag SET OF (0x31).
        signed_attrs_der = b"\x31" + node.raw[1:]
        for attr in node.children:
            attr_oid = attr.children[0].as_oid()
            values = attr.children[1].children
            if not values:
                continue
            if attr_oid == OID_MESSAGE_DIGEST:
                message_digest = values[0].octets()
            elif attr_oid == OID_CONTENT_TYPE:
                content_type = values[0].as_oid()
            elif attr_oid == OID_SIGNING_TIME:
                try:
                    signing_time = values[0].as_time()
                except ValueError:
                    pass
        idx += 1

    sig_alg = ch[idx]
    idx += 1
    sig_oid = sig_alg.children[0].as_oid()
    sig_params = sig_alg.children[1] if len(sig_alg.children) > 1 else None
    signature = ch[idx].octets()
    idx += 1
    unsigned = idx < len(ch) and ch[idx].is_(der.CONTEXT, 1)

    return SignerInfo(
        digest_oid=digest_oid,
        digest_name=HASHES.get(digest_oid, (digest_oid, None))[0],
        sig_oid=sig_oid,
        sig_name=SIG_NAMES.get(sig_oid, sig_oid),
        sig_params=sig_params,
        signature=signature,
        signed_attrs_der=signed_attrs_der,
        message_digest=message_digest,
        content_type=content_type,
        signing_time=signing_time,
        sid_issuer_der=issuer_der,
        sid_serial=serial,
        sid_ski=ski,
        has_unsigned_attrs=unsigned,
    )


def find_signer_certificate(cms: Cms, signer: SignerInfo) -> Optional[x509.Certificate]:
    """Localiza, entre os certificados embutidos, o do assinante (via SID)."""
    for cert in cms.certificates:
        if signer.sid_serial is not None:
            if cert.serial_number != signer.sid_serial:
                continue
            if signer.sid_issuer_der is None or cert.issuer.public_bytes() == signer.sid_issuer_der:
                return cert
        elif signer.sid_ski is not None:
            try:
                ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            except x509.ExtensionNotFound:
                continue
            if ski.value.digest == signer.sid_ski:
                return cert
    if signer.sid_serial is not None:  # fallback: só pelo serial
        for cert in cms.certificates:
            if cert.serial_number == signer.sid_serial:
                return cert
    return None


def hash_class(digest_oid: str):
    entry = HASHES.get(digest_oid)
    if entry is None:
        raise CmsError(f"algoritmo de hash não suportado: {digest_oid}")
    return entry[1]


def compute_digest(digest_oid: str, data_parts: list[bytes]) -> bytes:
    h = hashes.Hash(hash_class(digest_oid)())
    for part in data_parts:
        h.update(part)
    return h.finalize()


@dataclass
class VerifyResult:
    digest_ok: bool          # hash do documento == messageDigest assinado
    signature_ok: bool       # assinatura sobre signedAttrs confere com a chave pública
    computed_digest: bytes
    detail: str = ""


def verify_signer(signer: SignerInfo, cert: x509.Certificate, data_parts: list[bytes]) -> VerifyResult:
    """Executa as duas verificações criptográficas descritas no topo do módulo."""
    computed = compute_digest(signer.digest_oid, data_parts)

    if signer.signed_attrs_der is not None:
        if signer.message_digest is None:
            return VerifyResult(False, False, computed, "atributo messageDigest ausente")
        digest_ok = hmac.compare_digest(computed, signer.message_digest)
        signed_bytes = signer.signed_attrs_der
    else:
        # Sem atributos assinados: a assinatura é calculada direto sobre o conteúdo.
        digest_ok = True
        signed_bytes = b"".join(data_parts)

    try:
        _verify_signature(signer, cert, signed_bytes)
        sig_ok, detail = True, ""
    except InvalidSignature:
        sig_ok, detail = False, "a assinatura não confere com a chave pública do certificado"
    except (CmsError, TypeError, ValueError) as exc:
        sig_ok, detail = False, str(exc)
    return VerifyResult(digest_ok, sig_ok, computed, detail)


def _verify_signature(signer: SignerInfo, cert: x509.Certificate, data: bytes) -> None:
    pub = cert.public_key()
    hash_alg = hash_class(signer.digest_oid)()
    if isinstance(pub, rsa.RSAPublicKey):
        if signer.sig_oid == OID_RSASSA_PSS:
            pad, hash_alg = _pss_params(signer)
            pub.verify(signer.signature, data, pad, hash_alg)
        else:
            pub.verify(signer.signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signer.signature, data, ec.ECDSA(hash_alg))
    else:
        raise CmsError(f"tipo de chave pública não suportado: {type(pub).__name__}")


def _pss_params(signer: SignerInfo):
    """Lê os parâmetros RSASSA-PSS (hash, MGF1, tamanho do salt)."""
    hash_oid, mgf_hash_oid, salt_len = "1.3.14.3.2.26", "1.3.14.3.2.26", 20
    if signer.sig_params is not None:
        for item in signer.sig_params.children:
            if item.is_(der.CONTEXT, 0):
                hash_oid = item.children[0].children[0].as_oid()
            elif item.is_(der.CONTEXT, 1):
                mgf_hash_oid = item.children[0].children[1].children[0].as_oid()
            elif item.is_(der.CONTEXT, 2):
                salt_len = item.children[0].as_int()
    hash_alg = hash_class(hash_oid)()
    mgf = padding.MGF1(hash_class(mgf_hash_oid)())
    return padding.PSS(mgf=mgf, salt_length=salt_len), hash_alg
