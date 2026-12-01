"""Funcionalidades 3 e 4 — validação de assinaturas e detecção de alterações.

Para cada assinatura encontrada (``/ByteRange`` + ``/Contents``) o validador
produz TRÊS conclusões independentes:

1. Validade criptográfica  — o hash dos bytes assinados confere e a assinatura
   RSA/ECDSA confere com a chave pública do certificado?
2. Integridade do documento — existem bytes/objetos adicionados ou alterados
   DEPOIS da assinatura (atualizações incrementais)?
3. Confiança do certificado — a cadeia chega a uma âncora de confiança?
"""

from __future__ import annotations

import datetime as dt
import io
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

import pikepdf
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID

from . import cms as cmsmod
from . import trust
from .certs import nome_legivel

RE_BYTERANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")
RE_HEX = re.compile(rb"^<([0-9A-Fa-f\s]*)>$")


# --------------------------------------------------------------------------
# Modelos de resultado
# --------------------------------------------------------------------------
@dataclass
class InfoCertificado:
    titular: str
    emissor: str
    numero_serie: str
    valido_de: dt.datetime
    valido_ate: dt.datetime
    algoritmo_chave: str
    algoritmo_assinatura: str
    sha256: str
    usos: List[str]
    eh_ac: bool
    autoassinado: bool


@dataclass
class RevisaoPosterior:
    bytes_extras: int
    novas_assinaturas: int = 0
    alteracoes: List[str] = field(default_factory=list)

    @property
    def somente_assinaturas(self) -> bool:
        return self.novas_assinaturas > 0 and not self.alteracoes


@dataclass
class ResultadoAssinatura:
    indice: int
    byte_range: Tuple[int, int, int, int]
    subfiltro: str = ""
    nome: Optional[str] = None
    motivo: Optional[str] = None
    local: Optional[str] = None
    data_declarada: Optional[str] = None
    erro: Optional[str] = None                    # estrutura inválida / não verificável
    algoritmo_hash: str = ""
    algoritmo_assinatura: str = ""
    hash_calculado: str = ""
    hash_assinado: str = ""
    hash_confere: bool = False
    assinatura_confere: bool = False
    detalhe_cripto: str = ""
    cobre_documento: bool = False
    revisao_posterior: Optional[RevisaoPosterior] = None
    horario_assinatura: Optional[dt.datetime] = None
    certificado: Optional[InfoCertificado] = None
    certificado_valido_na_assinatura: Optional[bool] = None
    certificado_expirado_hoje: Optional[bool] = None
    confianca: Optional[trust.AvaliacaoConfianca] = None
    avisos: List[str] = field(default_factory=list)

    # ---- conclusões ------------------------------------------------------
    @property
    def cripto_valida(self) -> bool:
        return self.erro is None and self.hash_confere and self.assinatura_confere

    @property
    def alterado_apos_assinatura(self) -> bool:
        if self.erro is not None or self.cobre_documento:
            return False
        rev = self.revisao_posterior
        return rev is None or not rev.somente_assinaturas

    @property
    def integridade(self) -> str:
        """INVALIDA | COMPROMETIDA | OK"""
        if not self.cripto_valida:
            return "INVALIDA"
        return "COMPROMETIDA" if self.alterado_apos_assinatura else "OK"


@dataclass
class Relatorio:
    arquivo: str
    tamanho: int
    assinaturas: List[ResultadoAssinatura] = field(default_factory=list)

    @property
    def tem_assinaturas(self) -> bool:
        return bool(self.assinaturas)

    @property
    def tudo_ok(self) -> bool:
        return self.tem_assinaturas and all(a.integridade == "OK" for a in self.assinaturas)


# --------------------------------------------------------------------------
# API principal
# --------------------------------------------------------------------------
def validar_pdf(
    caminho: Path,
    ancoras: Optional[List[x509.Certificate]] = None,
) -> Relatorio:
    dados = Path(caminho).read_bytes()
    relatorio = Relatorio(str(caminho), len(dados))
    ancoras = ancoras or []

    encontrados = sorted(
        {tuple(int(x) for x in m.groups()) for m in RE_BYTERANGE.finditer(dados)},
        key=lambda br: br[2] + br[3],
    )
    metadados = _metadados_assinaturas(dados)

    for i, br in enumerate(encontrados, start=1):
        res = ResultadoAssinatura(indice=i, byte_range=br)  # type: ignore[arg-type]
        res.__dict__.update(metadados.get(br, {}))
        try:
            _validar_uma(dados, br, res, ancoras)
        except (cmsmod.CmsError, ValueError) as exc:
            res.erro = str(exc)
        relatorio.assinaturas.append(res)
    return relatorio


def _validar_uma(dados: bytes, br, res: ResultadoAssinatura, ancoras) -> None:
    a, b, c, d = br
    # -- sanidade da ByteRange (evita ataques de "signature wrapping") --------
    if a != 0 or not (0 < b < c) or c + d > len(dados):
        raise ValueError("ByteRange inválida (fora dos limites do arquivo)")
    lacuna = dados[b:c]
    m = RE_HEX.match(lacuna)
    if not m:
        raise ValueError("a área não coberta pela ByteRange não é exatamente o valor de /Contents")

    blob = bytes.fromhex(re.sub(rb"\s", b"", m.group(1)).decode())
    cms = cmsmod.parse_cms(blob)
    signer = cms.signers[0]
    cert = cmsmod.find_signer_certificate(cms, signer)
    if cert is None:
        raise ValueError("o certificado do assinante não está embutido na assinatura")

    partes = [dados[a : a + b], dados[c : c + d]]
    ver = cmsmod.verify_signer(signer, cert, partes)

    res.algoritmo_hash = signer.digest_name
    res.algoritmo_assinatura = signer.sig_name
    res.hash_calculado = ver.computed_digest.hex()
    res.hash_assinado = signer.message_digest.hex() if signer.message_digest else ""
    res.hash_confere = ver.digest_ok
    res.assinatura_confere = ver.signature_ok
    res.detalhe_cripto = ver.detail
    res.horario_assinatura = signer.signing_time
    if signer.digest_name in ("SHA-1",):
        res.avisos.append("algoritmo de hash SHA-1 é considerado fraco")
    if signer.has_unsigned_attrs:
        res.avisos.append("a assinatura contém atributos não assinados (ex.: carimbo do tempo) que não foram verificados")

    # -- alterações posteriores ---------------------------------------------
    fim = c + d
    res.cobre_documento = dados[fim:].strip() == b""
    if not res.cobre_documento:
        res.revisao_posterior = _analisar_revisao_posterior(dados, fim)

    # -- certificado ------------------------------------------------------------
    res.certificado = info_certificado(cert)
    momento = signer.signing_time
    if momento is None:
        momento = _parse_data_pdf(res.data_declarada)
    agora = dt.datetime.now(dt.timezone.utc)
    if momento is not None:
        res.certificado_valido_na_assinatura = cert.not_valid_before_utc <= momento <= cert.not_valid_after_utc
        if not res.certificado_valido_na_assinatura:
            res.avisos.append("a assinatura foi feita fora do período de validade do certificado")
    res.certificado_expirado_hoje = not (cert.not_valid_before_utc <= agora <= cert.not_valid_after_utc)
    res.confianca = trust.avaliar(cert, cms.certificates, ancoras)
    if res.horario_assinatura is not None:
        res.avisos.append(
            "o horário da assinatura é declarado pelo próprio assinante (sem carimbo do tempo de terceiros)"
        )


# --------------------------------------------------------------------------
# Certificado
# --------------------------------------------------------------------------
def info_certificado(cert: x509.Certificate) -> InfoCertificado:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        alg_chave = f"RSA {pub.key_size} bits"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        alg_chave = f"ECDSA {pub.curve.name}"
    else:
        alg_chave = type(pub).__name__
    usos: List[str] = []
    eh_ac = False
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        nomes = {
            "digital_signature": "assinatura digital", "content_commitment": "não-repúdio",
            "key_encipherment": "cifragem de chave", "data_encipherment": "cifragem de dados",
            "key_agreement": "acordo de chave", "key_cert_sign": "assinar certificados",
            "crl_sign": "assinar LCR",
        }
        usos = [rot for attr, rot in nomes.items() if getattr(ku, attr)]
    except x509.ExtensionNotFound:
        pass
    try:
        eh_ac = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        pass
    try:
        alg_assin = cert.signature_algorithm_oid._name
    except AttributeError:
        alg_assin = cert.signature_algorithm_oid.dotted_string
    return InfoCertificado(
        titular=nome_legivel(cert.subject),
        emissor=nome_legivel(cert.issuer),
        numero_serie=format(cert.serial_number, "X"),
        valido_de=cert.not_valid_before_utc,
        valido_ate=cert.not_valid_after_utc,
        algoritmo_chave=alg_chave,
        algoritmo_assinatura=alg_assin,
        sha256=cert.fingerprint(hashes.SHA256()).hex().upper(),
        usos=usos,
        eh_ac=eh_ac,
        autoassinado=trust.eh_autoassinado(cert),
    )


# --------------------------------------------------------------------------
# Metadados do dicionário de assinatura (/Reason, /Location, /Name, /M)
# --------------------------------------------------------------------------
def _metadados_assinaturas(dados: bytes) -> dict:
    out: dict = {}
    try:
        pdf = pikepdf.open(io.BytesIO(dados))
    except Exception:
        return out
    try:
        for obj in pdf.objects:
            if not isinstance(obj, pikepdf.Dictionary) or "/ByteRange" not in obj:
                continue
            try:
                br = tuple(int(x) for x in obj.ByteRange)
            except Exception:
                continue

            def txt(chave):
                try:
                    return str(obj[chave]) if chave in obj else None
                except Exception:
                    return None

            out[br] = {
                "subfiltro": str(obj.get("/SubFilter", "")).lstrip("/"),
                "nome": txt("/Name"),
                "motivo": txt("/Reason"),
                "local": txt("/Location"),
                "data_declarada": txt("/M"),
            }
    except Exception:
        pass
    return out


def _parse_data_pdf(valor: Optional[str]) -> Optional[dt.datetime]:
    if not valor:
        return None
    m = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", valor)
    if not m:
        return None
    partes = [int(x) if x else d for x, d in zip(m.groups(), (0, 1, 1, 0, 0, 0))]
    try:
        return dt.datetime(*partes, tzinfo=dt.timezone.utc)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Análise do que foi acrescentado DEPOIS da assinatura
# --------------------------------------------------------------------------
_IGNORAR = {"/Annots", "/AcroForm", "/Fields", "/SigFlags", "/Kids", "/DSS"}


def _analisar_revisao_posterior(dados: bytes, fim: int) -> RevisaoPosterior:
    """Compara o PDF até o fim da área assinada com o PDF completo, objeto a objeto."""
    rev = RevisaoPosterior(bytes_extras=len(dados) - fim)
    try:
        antigo = pikepdf.open(io.BytesIO(dados[:fim]))
        novo = pikepdf.open(io.BytesIO(dados))
    except Exception as exc:
        rev.alteracoes.append(f"não foi possível interpretar a revisão posterior ({exc})")
        return rev

    for obj in novo.objects:
        num, gen = obj.objgen
        if isinstance(obj, pikepdf.Stream):
            tipo = str(obj.get("/Type", ""))
            if tipo in ("/XRef", "/ObjStm"):
                continue
        velho = antigo.get_object((num, gen))
        if velho is None:
            _classificar_novo(rev, obj, num)
            continue
        diff = _diferenca(velho, obj)
        if diff:
            rev.alteracoes.append(f"objeto {num} alterado: {diff}")
    if not rev.alteracoes and rev.novas_assinaturas == 0:
        rev.alteracoes.append(
            f"{rev.bytes_extras} byte(s) adicionados após a assinatura, sem nenhum objeto reconhecível"
        )
    return rev


def _classificar_novo(rev: RevisaoPosterior, obj, num: int) -> None:
    if isinstance(obj, pikepdf.Stream):
        if str(obj.get("/Subtype", "")) == "/Form" and "/BBox" in obj:
            return  # aparência de campo; validada junto do widget
        rev.alteracoes.append(f"novo fluxo de conteúdo (objeto {num})")
        return
    if isinstance(obj, pikepdf.Dictionary):
        if str(obj.get("/Type", "")) == "/Sig" or "/ByteRange" in obj:
            rev.novas_assinaturas += 1
            return
        if str(obj.get("/FT", "")) == "/Sig" or str(obj.get("/Subtype", "")) == "/Widget":
            return
        tipo = str(obj.get("/Type", "")) or "dicionário"
        rev.alteracoes.append(f"novo objeto {num} ({tipo})")
        return
    rev.alteracoes.append(f"novo objeto {num}")


def _rep(valor) -> bytes:
    """Representação canônica de um valor PDF (referências indiretas ficam como 'N G R')."""
    try:
        return valor.unparse(False)
    except AttributeError:          # int, bool, Decimal... convertidos pelo pikepdf
        return repr(valor).encode()


def _diferenca(velho, novo) -> str:
    """Descreve a diferença entre duas versões de um objeto, ignorando campos de assinatura."""
    try:
        if isinstance(novo, pikepdf.Stream) or isinstance(velho, pikepdf.Stream):
            if not (isinstance(novo, pikepdf.Stream) and isinstance(velho, pikepdf.Stream)):
                return "tipo do objeto mudou"
            if velho.read_raw_bytes() != novo.read_raw_bytes():
                return "conteúdo do fluxo modificado"
        if isinstance(novo, pikepdf.Dictionary):
            if not isinstance(velho, pikepdf.Dictionary):
                return "tipo do objeto mudou"
            chaves = (set(velho.keys()) | set(novo.keys())) - _IGNORAR
            mudou = sorted(
                k for k in chaves
                if (k in velho) != (k in novo) or (k in velho and _rep(velho[k]) != _rep(novo[k]))
            )
            return ("campos modificados: " + ", ".join(mudou)) if mudou else ""
        if isinstance(novo, pikepdf.Array):
            if not isinstance(velho, pikepdf.Array):
                return "tipo do objeto mudou"
            antigos = [_rep(x) for x in velho]
            atuais = [_rep(x) for x in novo]
            return "" if all(x in atuais for x in antigos) else "itens removidos/alterados"
        return "" if _rep(velho) == _rep(novo) else "valor modificado"
    except Exception as exc:  # comparação impossível -> trata como alteração
        return f"não foi possível comparar ({exc})"
