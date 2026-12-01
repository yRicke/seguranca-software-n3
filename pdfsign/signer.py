"""Funcionalidade 2 — assinatura digital de PDF (ISO 32000, ``adbe.pkcs7.detached``).

Fluxo:

1. Lê o PDF original e anexa (atualização incremental) o dicionário de
   assinatura ``/Type /Sig`` com um espaço reservado para ``/Contents`` e uma
   ``/ByteRange`` provisória, além do campo (widget) de assinatura.
2. Define a ``/ByteRange``: todos os bytes do arquivo, EXCETO o valor
   hexadecimal de ``/Contents`` (onde ficará a própria assinatura).
3. Calcula o hash (SHA-256) desses bytes e assina com a chave privada RSA do
   assinante, produzindo um CMS/PKCS#7 destacado que inclui o certificado.
4. Grava o CMS (em hexadecimal) dentro do espaço reservado.

Nenhum byte do PDF original é alterado: a assinatura é uma revisão anexada.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

import pikepdf

from . import pdfio
from .certs import Identidade

TAMANHO_ASSINATURA = 16384   # bytes reservados para o CMS (32768 caracteres hex)
LARGURA_BYTERANGE = 48       # largura fixa do texto da /ByteRange (preenchida com espaços)


class SignError(Exception):
    """Erro durante a assinatura."""


@dataclass
class ResultadoAssinatura:
    saida: Path
    byte_range: Tuple[int, int, int, int]
    hash_hex: str
    tamanho_original: int
    tamanho_final: int


def assinar_pdf(
    entrada: Path,
    saida: Path,
    identidade: Identidade,
    *,
    motivo: Optional[str] = None,
    local: Optional[str] = None,
    contato: Optional[str] = None,
    visivel: bool = False,
    pagina: int = 1,
    posicao: Tuple[float, float, float, float] = (36, 36, 260, 70),
) -> ResultadoAssinatura:
    entrada, saida = Path(entrada), Path(saida)
    if not entrada.is_file():
        raise SignError(f"arquivo não encontrado: {entrada}")
    original = entrada.read_bytes()
    if not original.lstrip().startswith(b"%PDF-"):
        raise SignError("o arquivo não parece ser um PDF")

    try:
        doc = pdfio.abrir(original)
    except pdfio.PdfError as exc:
        raise SignError(str(exc)) from exc
    pdf = doc.pdf
    if not 1 <= pagina <= len(pdf.pages):
        raise SignError(f"página {pagina} inexistente (o PDF tem {len(pdf.pages)})")
    page = pdf.pages[pagina - 1].obj

    cert = identidade.certificado
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    agora = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    # ---- 1. objetos novos ---------------------------------------------------
    sig_obj = doc.alocar_objeto()
    widget = doc.alocar_objeto()
    ap_obj = doc.alocar_objeto() if visivel else None
    n_existentes = original.count(b"/ByteRange")
    nome_campo = f"Assinatura{n_existentes + 1}"

    corpo_sig = b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached"
    corpo_sig += b" /ByteRange [" + b" " * LARGURA_BYTERANGE + b"]"
    corpo_sig += b" /Contents <" + b"0" * (2 * TAMANHO_ASSINATURA) + b">"
    corpo_sig += b" /M " + pdfio.data_pdf(agora)
    corpo_sig += b" /Name " + pdfio.texto_pdf(cn)
    if motivo:
        corpo_sig += b" /Reason " + pdfio.texto_pdf(motivo)
    if local:
        corpo_sig += b" /Location " + pdfio.texto_pdf(local)
    if contato:
        corpo_sig += b" /ContactInfo " + pdfio.texto_pdf(contato)
    corpo_sig += b" >>"

    x, y, larg, alt = posicao if visivel else (0, 0, 0, 0)
    corpo_widget = (
        b"<< /Type /Annot /Subtype /Widget /FT /Sig /T " + pdfio.texto_pdf(nome_campo)
        + b" /V %d 0 R /F 132 /Rect [%s] /P %s" % (
            sig_obj.objgen[0],
            f"{x:g} {y:g} {x + larg:g} {y + alt:g}".encode(),
            page.unparse(False),
        )
    )
    if ap_obj is not None:
        corpo_widget += b" /AP << /N %d 0 R >>" % ap_obj.objgen[0]
    corpo_widget += b" >>"

    rev = pdfio.Revisao()
    rev.adicionar(sig_obj.objgen[0], corpo_sig)
    rev.adicionar(widget.objgen[0], corpo_widget)
    if ap_obj is not None:
        rev.adicionar(ap_obj.objgen[0], _aparencia(cn, agora, motivo, larg, alt))

    # ---- 2. objetos existentes que precisam referenciar o novo campo ---------
    donos = {}   # nº do objeto -> objeto pikepdf (para serializar o valor final)

    def marcar(obj, fallback):
        dono = obj if obj.is_indirect else fallback
        donos[dono.objgen[0]] = dono

    annots = page.get("/Annots")
    if annots is None:
        page.Annots = pikepdf.Array([widget])
        marcar(page, page)
    else:
        annots.append(widget)
        marcar(annots, page)

    raiz = pdf.Root
    acro = raiz.get("/AcroForm")
    if acro is None:
        raiz.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([widget]), SigFlags=3)
        marcar(raiz, raiz)
    else:
        campos = acro.get("/Fields")
        if campos is None:
            acro.Fields = pikepdf.Array([widget])
            marcar(acro, raiz)
        else:
            campos.append(widget)
            marcar(campos, raiz)
        acro.SigFlags = int(acro.get("/SigFlags", 0)) | 3
        marcar(acro, raiz)
    for num, obj in donos.items():
        rev.adicionar(num, obj.unparse(True), obj.objgen[1])

    # ---- 3. monta o arquivo e define a ByteRange -----------------------------
    res = pdfio.anexar_revisao(doc, rev)
    pdf_bytes = res.pdf
    off = res.offsets[sig_obj.objgen[0]]
    br_ini = pdf_bytes.index(b"/ByteRange [", off) + len(b"/ByteRange [")
    c_ini = pdf_bytes.index(b"/Contents <", off) + len(b"/Contents ")   # posição do '<'
    c_fim = c_ini + 1 + 2 * TAMANHO_ASSINATURA + 1                       # logo após o '>'
    total = len(pdf_bytes)
    byte_range = (0, c_ini, c_fim, total - c_fim)
    texto_br = ("%d %d %d %d" % byte_range).encode()
    if len(texto_br) > LARGURA_BYTERANGE:
        raise SignError("ByteRange maior que o espaço reservado")
    pdf_bytes[br_ini : br_ini + LARGURA_BYTERANGE] = texto_br.ljust(LARGURA_BYTERANGE)

    # ---- 4. hash + assinatura (CMS/PKCS#7 destacado) --------------------------
    a_assinar = bytes(pdf_bytes[0:c_ini]) + bytes(pdf_bytes[c_fim:])
    builder = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(a_assinar)
        .add_signer(cert, identidade.chave, hashes.SHA256())
    )
    for extra in identidade.cadeia:
        builder = builder.add_certificate(extra)
    cms = builder.sign(
        serialization.Encoding.DER,
        [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.NoCapabilities],
    )
    if len(cms) > TAMANHO_ASSINATURA:
        raise SignError("assinatura maior que o espaço reservado (cadeia de certificados muito grande)")
    hex_cms = cms.hex().upper().ljust(2 * TAMANHO_ASSINATURA, "0").encode()
    pdf_bytes[c_ini + 1 : c_fim - 1] = hex_cms

    # ---- 5. conferências finais e gravação ------------------------------------
    assert pdf_bytes[: len(original)] == original, "o conteúdo original foi modificado"
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_bytes(pdf_bytes)

    h = hashes.Hash(hashes.SHA256())
    h.update(a_assinar)
    return ResultadoAssinatura(saida, byte_range, h.finalize().hex(), len(original), len(pdf_bytes))


def _aparencia(cn: str, momento: dt.datetime, motivo: Optional[str], larg: float, alt: float) -> bytes:
    """Fluxo de aparência (carimbo visual). É apenas decoração: a validade vem do CMS."""

    def lit(texto: str) -> bytes:
        b = texto.encode("cp1252", errors="replace")
        return b"(" + b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"

    linhas = [
        "Assinado digitalmente por:",
        cn[:48],
        momento.strftime("Data: %d/%m/%Y %H:%M:%S UTC"),
    ]
    if motivo:
        linhas.append(("Motivo: " + motivo)[:52])
    conteudo = b"q 0.96 g 0 0 %g %g re f Q 0.4 G 0.8 w 0.4 0.4 %g %g re S\n" % (larg, alt, larg - 0.8, alt - 0.8)
    conteudo += b"BT /F1 8 Tf 0 g 6 %g Td 10 TL\n" % (alt - 14)
    for linha in linhas:
        conteudo += lit(linha) + b" Tj T*\n"
    conteudo += b"ET"
    return (
        b"<< /Type /XObject /Subtype /Form /BBox [0 0 %g %g] "
        b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
        b"/Encoding /WinAnsiEncoding >> >> >> /Length %d >>\nstream\n" % (larg, alt, len(conteudo))
        + conteudo + b"\nendstream"
    )
