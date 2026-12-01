"""Avaliação de CONFIANÇA do certificado (independente da validade criptográfica).

Uma assinatura pode ser matematicamente perfeita e o certificado ainda assim
não ser confiável. São duas perguntas diferentes:

* a assinatura é válida?          -> módulo ``cms`` / ``validator``
* o certificado é confiável?      -> este módulo

Resultados possíveis:

CONFIAVEL      a cadeia chega a uma âncora de confiança (certificado que o
               usuário/sistema declarou confiar).
AUTOASSINADO   certificado emitido por ele mesmo e que NÃO está no repositório
               de confiança.
SEM_CADEIA     certificado emitido por uma AC desconhecida: a cadeia não chega
               a nenhuma âncora reconhecida (ou está incompleta).
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes

CONFIAVEL = "CONFIAVEL"
AUTOASSINADO = "AUTOASSINADO"
SEM_CADEIA = "SEM_CADEIA"

ROTULOS = {
    CONFIAVEL: "CONFIÁVEL",
    AUTOASSINADO: "AUTOASSINADO (não confiável)",
    SEM_CADEIA: "SEM CADEIA DE CONFIANÇA RECONHECIDA",
}

MAX_PROFUNDIDADE = 10


@dataclass
class AvaliacaoConfianca:
    status: str
    cadeia: List[x509.Certificate] = field(default_factory=list)
    ancora: Optional[x509.Certificate] = None
    mensagens: List[str] = field(default_factory=list)

    @property
    def rotulo(self) -> str:
        return ROTULOS[self.status]


def impressao_digital(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())


def emitido_por(cert: x509.Certificate, candidato: x509.Certificate) -> bool:
    """True se ``candidato`` é o emissor direto de ``cert`` (nome + assinatura conferem)."""
    try:
        cert.verify_directly_issued_by(candidato)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def eh_autoassinado(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer and emitido_por(cert, cert)


def _eh_ac(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return False
    return bool(bc.value.ca)


def _procurar_emissor(cert: x509.Certificate, candidatos: Iterable[x509.Certificate]):
    for cand in candidatos:
        if impressao_digital(cand) == impressao_digital(cert):
            continue
        if _eh_ac(cand) and emitido_por(cert, cand):
            return cand
    return None


def avaliar(
    cert: x509.Certificate,
    embutidos: Iterable[x509.Certificate],
    ancoras: Iterable[x509.Certificate],
) -> AvaliacaoConfianca:
    """Monta a cadeia do certificado e verifica se ela termina numa âncora de confiança."""
    ancoras = list(ancoras)
    embutidos = list(embutidos)
    por_digital = {impressao_digital(a): a for a in ancoras}

    cadeia = [cert]
    atual = cert
    for _ in range(MAX_PROFUNDIDADE):
        if impressao_digital(atual) in por_digital:
            return AvaliacaoConfianca(
                CONFIAVEL, cadeia, atual,
                ["o certificado está no repositório de confiança" if atual is cert
                 else "a cadeia termina em uma âncora de confiança"],
            )
        ancora = _procurar_emissor(atual, ancoras)
        if ancora is not None:
            cadeia.append(ancora)
            return AvaliacaoConfianca(
                CONFIAVEL, cadeia, ancora, ["emitido por uma AC presente no repositório de confiança"]
            )
        if eh_autoassinado(atual):
            break  # raiz alcançada e ela não é confiável
        proximo = _procurar_emissor(atual, embutidos)
        if proximo is None:
            break  # cadeia incompleta
        cadeia.append(proximo)
        atual = proximo

    if len(cadeia) == 1 and eh_autoassinado(cert):
        return AvaliacaoConfianca(
            AUTOASSINADO, cadeia, None,
            ["emissor e titular são o mesmo; o certificado não está no repositório de confiança"],
        )
    if eh_autoassinado(cadeia[-1]):
        msg = "a cadeia termina em uma raiz autoassinada que não está no repositório de confiança"
    else:
        msg = "o emissor do certificado é desconhecido (cadeia incompleta ou AC não reconhecida)"
    return AvaliacaoConfianca(SEM_CADEIA, cadeia, None, [msg])


# --------------------------------------------------------------------------
# Repositório de confiança
# --------------------------------------------------------------------------
def carregar_ancoras(arquivos: Iterable[Path] = (), pastas: Iterable[Path] = (), sistema: bool = False):
    """Lê certificados PEM/DER dos arquivos, pastas e (opcionalmente) do sistema."""
    certs: List[x509.Certificate] = []
    caminhos = [Path(a) for a in arquivos]
    for pasta in pastas:
        pasta = Path(pasta)
        if pasta.is_dir():
            caminhos += sorted(p for p in pasta.iterdir() if p.suffix.lower() in (".pem", ".crt", ".cer"))
    for caminho in caminhos:
        certs += _ler(caminho.read_bytes())
    if sistema:
        certs += _ancoras_do_sistema()
    return certs


def _ler(dados: bytes) -> List[x509.Certificate]:
    try:
        if b"-----BEGIN" in dados:
            return list(x509.load_pem_x509_certificates(dados))
        return [x509.load_der_x509_certificate(dados)]
    except ValueError:
        return []


def _ancoras_do_sistema() -> List[x509.Certificate]:
    fontes = []
    vp = ssl.get_default_verify_paths()
    for f in (vp.cafile, vp.openssl_cafile):
        if f:
            fontes.append(Path(f))
    try:
        import certifi  # opcional

        fontes.append(Path(certifi.where()))
    except ImportError:
        pass
    certs: List[x509.Certificate] = []
    for f in fontes:
        if f.is_file():
            certs += _ler(f.read_bytes())
    return certs
