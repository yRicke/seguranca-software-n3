"""Leitura da estrutura do PDF e escrita de *atualização incremental*.

Assinar um PDF não reescreve o arquivo: os bytes originais são mantidos
exatamente como estão e novos objetos (dicionário da assinatura, campo de
assinatura, catálogo/página atualizados) são ANEXADOS ao final, seguidos de uma
nova tabela xref. É assim que o conteúdo original fica preservado e que
várias assinaturas podem coexistir (cada uma cobre as revisões anteriores).
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import pikepdf


class PdfError(Exception):
    """PDF inválido, protegido ou não suportado."""


@dataclass
class Documento:
    """Visão do PDF original necessária para anexar uma revisão."""

    dados: bytes
    pdf: pikepdf.Pdf
    tamanho_xref: int            # /Size do trailer (próximo número de objeto livre)
    prev_xref: int               # offset do último xref (valor do último startxref)
    usa_xref_stream: bool
    _novos: int = 0

    def alocar_objeto(self) -> pikepdf.Object:
        """Reserva um objeto indireto com número >= /Size (nunca reutiliza números)."""
        while True:
            obj = self.pdf.make_indirect(pikepdf.Dictionary())
            if obj.objgen[0] >= self.tamanho_xref:
                return obj


def abrir(dados: bytes) -> Documento:
    try:
        pdf = pikepdf.open(io.BytesIO(dados))
    except pikepdf.PasswordError as exc:
        raise PdfError("PDF protegido por senha/criptografia: não é suportado") from exc
    except pikepdf.PdfError as exc:
        raise PdfError(f"arquivo PDF inválido: {exc}") from exc
    if pdf.is_encrypted:
        raise PdfError("PDF criptografado: não é suportado")

    matches = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", dados))
    if not matches:
        raise PdfError("startxref/%%EOF não encontrado")
    prev = int(matches[-1].group(1))

    maior = max(o.objgen[0] for o in pdf.objects)
    size = int(pdf.trailer.get("/Size", 0))
    tamanho = max(size, maior + 1)
    usa_stream = not dados[prev : prev + 4].lstrip().startswith(b"xref")
    return Documento(dados, pdf, tamanho, prev, usa_stream)


# --------------------------------------------------------------------------
# Escrita
# --------------------------------------------------------------------------
@dataclass
class Revisao:
    """Conjunto de objetos a anexar. ``corpo`` mapeia nº do objeto -> bytes."""

    objetos: Dict[int, bytes] = field(default_factory=dict)
    ordem: List[int] = field(default_factory=list)
    geracoes: Dict[int, int] = field(default_factory=dict)

    def adicionar(self, numero: int, corpo: bytes, geracao: int = 0) -> None:
        if numero not in self.objetos:
            self.ordem.append(numero)
        self.objetos[numero] = corpo
        self.geracoes[numero] = geracao


@dataclass
class Resultado:
    pdf: bytearray
    offsets: Dict[int, int]       # nº do objeto -> offset absoluto
    base: int                     # onde começa o trecho anexado


def anexar_revisao(doc: Documento, rev: Revisao) -> Resultado:
    """Monta ``original + objetos + xref + trailer`` (atualização incremental)."""
    out = bytearray(doc.dados)
    if not out.endswith((b"\n", b"\r")):
        out += b"\n"
    base = len(out)

    offsets: Dict[int, int] = {}
    for num in rev.ordem:
        offsets[num] = len(out)
        out += b"%d %d obj\n" % (num, rev.geracoes[num])
        out += rev.objetos[num]
        out += b"\nendobj\n"

    trailer = doc.pdf.trailer
    extras = b""
    if "/Info" in trailer:
        extras += b" /Info " + trailer.Info.unparse(False)
    if "/ID" in trailer:
        extras += b" /ID " + trailer.ID.unparse(True)
    root = trailer.Root.unparse(False)
    numeros = sorted(offsets)

    if not doc.usa_xref_stream:
        xref_pos = len(out)
        out += b"xref\n"
        for inicio, fim in _faixas(numeros):
            out += b"%d %d\n" % (inicio, fim - inicio + 1)
            for n in range(inicio, fim + 1):
                out += b"%010d %05d n \n" % (offsets[n], rev.geracoes[n])
        novo_size = max(doc.tamanho_xref, numeros[-1] + 1)
        out += b"trailer\n<< /Size %d /Root %s /Prev %d%s >>\n" % (
            novo_size, root, doc.prev_xref, extras,
        )
    else:
        # Arquivos com xref stream exigem que a atualização também use xref stream.
        xref_num = max(doc.tamanho_xref, numeros[-1] + 1)
        xref_pos = len(out)
        todos = numeros + [xref_num]
        offsets[xref_num] = xref_pos
        index, corpo = [], b""
        for inicio, fim in _faixas(todos):
            index += [inicio, fim - inicio + 1]
            for n in range(inicio, fim + 1):
                gen = rev.geracoes.get(n, 0)
                corpo += b"\x01" + offsets[n].to_bytes(4, "big") + gen.to_bytes(2, "big")
        out += b"%d 0 obj\n" % xref_num
        out += (
            b"<< /Type /XRef /Size %d /W [1 4 2] /Index [%s] /Root %s /Prev %d%s /Length %d >>\n"
            % (xref_num + 1, " ".join(map(str, index)).encode(), root, doc.prev_xref, extras, len(corpo))
        )
        out += b"stream\n" + corpo + b"\nendstream\nendobj\n"

    out += b"startxref\n%d\n%%%%EOF\n" % xref_pos
    return Resultado(out, offsets, base)


def _faixas(numeros: List[int]) -> List[tuple[int, int]]:
    """Agrupa números consecutivos: [3,4,5,9] -> [(3,5),(9,9)]."""
    faixas: List[tuple[int, int]] = []
    for n in numeros:
        if faixas and n == faixas[-1][1] + 1:
            faixas[-1] = (faixas[-1][0], n)
        else:
            faixas.append((n, n))
    return faixas


# --------------------------------------------------------------------------
# Serialização auxiliar
# --------------------------------------------------------------------------
def texto_pdf(valor: str) -> bytes:
    """String de texto PDF: literal para ASCII, UTF-16BE com BOM para o resto."""
    try:
        ascii_bytes = valor.encode("ascii")
    except UnicodeEncodeError:
        return b"<FEFF" + valor.encode("utf-16-be").hex().upper().encode() + b">"
    esc = (
        ascii_bytes.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        .replace(b"\r", b"\\r").replace(b"\n", b"\\n")
    )
    return b"(" + esc + b")"


def data_pdf(momento) -> bytes:
    """Data no formato PDF (D:AAAAMMDDHHmmSSZ), em UTC."""
    return b"(D:" + momento.strftime("%Y%m%d%H%M%S").encode() + b"Z)"
