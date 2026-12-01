"""Funcionalidade 1 — geração, exportação e leitura de certificados digitais.

* Par de chaves RSA (mínimo de 2048 bits).
* Certificado X.509 v3 autoassinado (ou emitido por uma AC local, para demonstrar
  uma cadeia de certificação).
* A chave privada NUNCA é gravada em claro: vai para um arquivo PKCS#12
  (.p12) protegido por senha. O certificado público é exportado em PEM e DER.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

MIN_RSA_BITS = 2048


class CertError(Exception):
    """Erro ao gerar ou carregar um certificado."""


@dataclass
class Identidade:
    """Credencial carregada de um arquivo PKCS#12: chave privada + certificados."""

    chave: rsa.RSAPrivateKey
    certificado: x509.Certificate
    cadeia: List[x509.Certificate]


def _nome(
    nome_comum: str,
    organizacao: Optional[str] = None,
    unidade: Optional[str] = None,
    pais: Optional[str] = None,
    estado: Optional[str] = None,
    cidade: Optional[str] = None,
    email: Optional[str] = None,
) -> x509.Name:
    attrs = []
    if pais:
        if len(pais) != 2:
            raise CertError("o país deve ser um código de 2 letras (ex.: BR)")
        attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, pais.upper()))
    if estado:
        attrs.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, estado))
    if cidade:
        attrs.append(x509.NameAttribute(NameOID.LOCALITY_NAME, cidade))
    if organizacao:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organizacao))
    if unidade:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unidade))
    if not nome_comum:
        raise CertError("o nome comum (CN) é obrigatório")
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, nome_comum))
    if email:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    return x509.Name(attrs)


def gerar_certificado(
    nome_comum: str,
    *,
    organizacao: Optional[str] = None,
    unidade: Optional[str] = None,
    pais: Optional[str] = "BR",
    estado: Optional[str] = None,
    cidade: Optional[str] = None,
    email: Optional[str] = None,
    bits: int = 2048,
    dias: int = 365,
    inicio: Optional[dt.datetime] = None,
    eh_ac: bool = False,
    emissor: Optional[Identidade] = None,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Gera o par de chaves RSA e o certificado X.509.

    Sem ``emissor`` o certificado é AUTOASSINADO (emissor == titular, assinado
    com a própria chave privada). Com ``emissor`` ele é assinado pela chave da
    AC informada, formando uma cadeia leaf -> AC.
    """
    if bits < MIN_RSA_BITS:
        raise CertError(f"tamanho de chave inseguro: use no mínimo {MIN_RSA_BITS} bits")
    if dias <= 0:
        raise CertError("o período de validade deve ser positivo")

    chave = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    titular = _nome(nome_comum, organizacao, unidade, pais, estado, cidade, email)

    agora = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    inicio = inicio or (agora - dt.timedelta(minutes=5))  # tolera pequena diferença de relógio
    if inicio.tzinfo is None:
        inicio = inicio.replace(tzinfo=dt.timezone.utc)
    fim = inicio + dt.timedelta(days=dias)

    if emissor is not None:
        nome_emissor = emissor.certificado.subject
        chave_emissor = emissor.chave
        ski_emissor = x509.SubjectKeyIdentifier.from_public_key(emissor.certificado.public_key())
    else:
        nome_emissor = titular
        chave_emissor = chave
        ski_emissor = x509.SubjectKeyIdentifier.from_public_key(chave.public_key())

    builder = (
        x509.CertificateBuilder()
        .subject_name(titular)
        .issuer_name(nome_emissor)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio)
        .not_valid_after(fim)
        .add_extension(x509.BasicConstraints(ca=eh_ac, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,          # não-repúdio
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=eh_ac,
                crl_sign=eh_ac,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier(ski_emissor.digest, None, None), critical=False)
    )
    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False
        )

    certificado = builder.sign(private_key=chave_emissor, algorithm=hashes.SHA256())
    return chave, certificado


def exportar(
    chave: rsa.RSAPrivateKey,
    certificado: x509.Certificate,
    pasta: Path,
    nome_base: str,
    senha: Optional[str],
    cadeia: Optional[List[x509.Certificate]] = None,
) -> dict[str, Path]:
    """Grava ``<base>.p12`` (privado, com senha), ``<base>.pem`` e ``<base>.cer`` (públicos)."""
    pasta.mkdir(parents=True, exist_ok=True)
    cn = certificado.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if senha:
        enc = serialization.BestAvailableEncryption(senha.encode("utf-8"))
    else:
        enc = serialization.NoEncryption()
    p12 = pkcs12.serialize_key_and_certificates(
        name=cn.encode("utf-8"), key=chave, cert=certificado, cas=cadeia or None, encryption_algorithm=enc
    )
    caminhos = {
        "p12": pasta / f"{nome_base}.p12",
        "pem": pasta / f"{nome_base}.pem",
        "cer": pasta / f"{nome_base}.cer",
    }
    caminhos["p12"].write_bytes(p12)
    try:
        caminhos["p12"].chmod(0o600)
    except OSError:
        pass
    caminhos["pem"].write_bytes(certificado.public_bytes(serialization.Encoding.PEM))
    caminhos["cer"].write_bytes(certificado.public_bytes(serialization.Encoding.DER))
    return caminhos


def carregar_identidade(caminho: Path, senha: Optional[str]) -> Identidade:
    """Abre um .p12/.pfx e devolve chave privada + certificado (+ cadeia)."""
    caminho = Path(caminho)
    if not caminho.is_file():
        raise CertError(f"arquivo não encontrado: {caminho}")
    try:
        chave, cert, extras = pkcs12.load_key_and_certificates(
            caminho.read_bytes(), senha.encode("utf-8") if senha else None
        )
    except ValueError as exc:
        raise CertError("não foi possível abrir o .p12 (senha incorreta ou arquivo inválido)") from exc
    if chave is None or cert is None:
        raise CertError("o arquivo .p12 não contém chave privada e certificado")
    if not isinstance(chave, rsa.RSAPrivateKey):
        raise CertError("somente chaves RSA são suportadas para assinar")
    return Identidade(chave, cert, list(extras or []))


def carregar_certificado_publico(caminho: Path) -> x509.Certificate:
    """Lê um certificado público em PEM ou DER."""
    dados = Path(caminho).read_bytes()
    try:
        if b"-----BEGIN" in dados:
            return x509.load_pem_x509_certificate(dados)
        return x509.load_der_x509_certificate(dados)
    except ValueError as exc:
        raise CertError(f"{caminho}: não é um certificado X.509 válido") from exc


def nome_legivel(nome: x509.Name) -> str:
    """Formata um DN em português: 'CN=..., O=..., C=BR'."""
    rotulos = {
        NameOID.COMMON_NAME: "CN",
        NameOID.ORGANIZATION_NAME: "O",
        NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
        NameOID.COUNTRY_NAME: "C",
        NameOID.STATE_OR_PROVINCE_NAME: "ST",
        NameOID.LOCALITY_NAME: "L",
        NameOID.EMAIL_ADDRESS: "E",
    }
    partes = []
    for attr in nome:
        partes.append(f"{rotulos.get(attr.oid, attr.oid.dotted_string)}={attr.value}")
    return ", ".join(partes)


def inicio_validade(cert: x509.Certificate) -> dt.datetime:
    return cert.not_valid_before_utc


def fim_validade(cert: x509.Certificate) -> dt.datetime:
    return cert.not_valid_after_utc
