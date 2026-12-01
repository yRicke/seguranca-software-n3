"""Funcionalidade 4 (apoio à demonstração) — adulterar um PDF já assinado.

Serve para mostrar, na apresentação, que a validação detecta alterações. Dois
tipos de adulteração, que o validador distingue:

``bytes``        altera bytes DENTRO da área assinada. O hash muda, então a
                 assinatura passa a ser CRIPTOGRAFICAMENTE INVÁLIDA.

``incremental``  anexa uma nova revisão ao final do arquivo (como faria um editor
                 de PDF que "salva" sobre o documento): desenha uma tarja
                 vermelha na página. Os bytes originalmente assinados continuam
                 intactos (a assinatura ainda confere), mas o validador
                 detecta o conteúdo acrescentado DEPOIS da assinatura.
"""

from __future__ import annotations

import re
from pathlib import Path

import pikepdf

from . import pdfio


class TamperError(Exception):
    pass


def adulterar(entrada: Path, saida: Path, modo: str = "bytes") -> str:
    dados = Path(entrada).read_bytes()
    if modo == "bytes":
        novo, descricao = _alterar_bytes(dados)
    elif modo == "incremental":
        novo, descricao = _revisao_incremental(dados)
    else:
        raise TamperError("modo desconhecido (use 'bytes' ou 'incremental')")
    Path(saida).write_bytes(novo)
    return descricao


def _limite_area_assinada(dados: bytes) -> int:
    """Offset onde começa o primeiro /Contents (para alterar só bytes assinados)."""
    m = re.search(rb"/Contents\s*<", dados)
    return m.start() if m else len(dados)


def _alterar_bytes(dados: bytes) -> tuple[bytes, str]:
    limite = _limite_area_assinada(dados)
    out = bytearray(dados)

    # 1) texto visível não comprimido: (Texto) Tj
    for m in re.finditer(rb"\(([A-Za-z]{3,})[^)]*\)\s*Tj", dados[:limite]):
        pos = m.start(1)
        antigo = out[pos]
        out[pos] = ord("X") if antigo != ord("X") else ord("Y")
        return bytes(out), f"texto alterado no byte {pos}: '{chr(antigo)}' -> '{chr(out[pos])}'"

    # 2) metadado textual (ex.: /Title (...), /Producer (...))
    for m in re.finditer(rb"/(Title|Producer|Author|Creator)\s*\(([^)]{2,})\)", dados[:limite]):
        pos = m.start(2)
        antigo = out[pos]
        out[pos] = ord("#")
        return bytes(out), f"metadado /{m.group(1).decode()} alterado no byte {pos}: '{chr(antigo)}' -> '#'"

    # 3) um byte do primeiro fluxo (stream)
    m = re.search(rb"stream\r?\n", dados[:limite])
    if m and limite - m.end() > 16:
        pos = m.end() + 8
        antigo = out[pos]
        out[pos] ^= 0xFF
        return bytes(out), f"byte {pos} do primeiro fluxo invertido ({antigo:#04x} -> {out[pos]:#04x})"

    raise TamperError("não encontrei onde alterar com segurança; edite o PDF manualmente")


def _revisao_incremental(dados: bytes) -> tuple[bytes, str]:
    try:
        doc = pdfio.abrir(dados)
    except pdfio.PdfError as exc:
        raise TamperError(str(exc)) from exc
    page = doc.pdf.pages[0].obj
    novo = doc.alocar_objeto()

    conteudo = b"q 1 0 0 rg 36 36 523 28 re f Q"   # tarja vermelha na base da página
    rev = pdfio.Revisao()
    rev.adicionar(
        novo.objgen[0],
        b"<< /Length %d >>\nstream\n" % len(conteudo) + conteudo + b"\nendstream",
    )

    atual = page.get("/Contents")
    if atual is None:
        page.Contents = novo
        dono = page
    elif isinstance(atual, pikepdf.Array):
        atual.append(novo)
        dono = atual if atual.is_indirect else page
    else:
        page.Contents = pikepdf.Array([atual, novo])
        dono = page
    rev.adicionar(dono.objgen[0], dono.unparse(True), dono.objgen[1])

    res = pdfio.anexar_revisao(doc, rev)
    return bytes(res.pdf), "nova revisão anexada ao final do arquivo: tarja vermelha desenhada na página 1"
