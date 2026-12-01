"""Leitor mínimo de ASN.1 (DER e BER com comprimento indefinido).

Só o necessário para ler uma estrutura CMS/PKCS#7 ``SignedData``. Implementado
à mão (em vez de usar uma biblioteca) para deixar explícito como a assinatura
embutida no PDF é organizada.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

# Classes de tag
UNIVERSAL, APPLICATION, CONTEXT, PRIVATE = 0, 1, 2, 3

# Números de tag universais usados
T_INTEGER = 2
T_OCTET_STRING = 4
T_OID = 6
T_SEQUENCE = 16
T_SET = 17
T_UTCTIME = 23
T_GENERALIZEDTIME = 24


class DerError(ValueError):
    """Estrutura ASN.1 inválida."""


@dataclass
class Node:
    cls: int
    constructed: bool
    number: int
    raw: bytes          # TLV completo (cabeçalho + conteúdo [+ EOC])
    content: bytes      # apenas o conteúdo
    header_len: int
    _children: Optional[List["Node"]] = field(default=None, repr=False)

    @property
    def children(self) -> List["Node"]:
        if not self.constructed:
            return []
        if self._children is None:
            self._children = parse_all(self.content)
        return self._children

    def is_(self, cls: int, number: int) -> bool:
        return self.cls == cls and self.number == number

    # -- conveniências de decodificação -------------------------------------
    def as_int(self) -> int:
        return int.from_bytes(self.content, "big", signed=True)

    def as_oid(self) -> str:
        return decode_oid(self.content)

    def as_time(self) -> datetime:
        text = self.content.decode("ascii")
        if self.number == T_UTCTIME:
            fmt = "%y%m%d%H%M%SZ" if len(text) == 13 else "%y%m%d%H%MZ"
        else:
            fmt = "%Y%m%d%H%M%SZ"
        return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)

    def octets(self) -> bytes:
        """Conteúdo de um OCTET STRING (primitivo ou construído/BER)."""
        if not self.constructed:
            return self.content
        return b"".join(c.octets() for c in self.children)


def parse(data: bytes, offset: int = 0) -> tuple[Node, int]:
    """Lê um TLV em ``data[offset:]``. Retorna (nó, próximo_offset)."""
    start = offset
    if offset >= len(data):
        raise DerError("dados insuficientes")
    first = data[offset]
    offset += 1
    cls = first >> 6
    constructed = bool(first & 0x20)
    number = first & 0x1F
    if number == 0x1F:  # tag em formato longo
        number = 0
        while True:
            if offset >= len(data):
                raise DerError("tag truncada")
            b = data[offset]
            offset += 1
            number = (number << 7) | (b & 0x7F)
            if not b & 0x80:
                break
    if offset >= len(data):
        raise DerError("comprimento ausente")
    length_byte = data[offset]
    offset += 1
    if length_byte == 0x80:  # comprimento indefinido (BER)
        if not constructed:
            raise DerError("comprimento indefinido em tipo primitivo")
        header_len = offset - start
        pos = offset
        while True:
            if pos >= len(data):
                raise DerError("fim-de-conteúdo ausente")
            if data[pos : pos + 2] == b"\x00\x00":
                content = data[offset:pos]
                end = pos + 2
                break
            _, pos = parse(data, pos)
        return Node(cls, constructed, number, data[start:end], content, header_len), end
    if length_byte & 0x80:
        n = length_byte & 0x7F
        if n == 0 or offset + n > len(data):
            raise DerError("comprimento inválido")
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    else:
        length = length_byte
    end = offset + length
    if end > len(data):
        raise DerError("conteúdo truncado")
    return (
        Node(cls, constructed, number, data[start:end], data[offset:end], offset - start),
        end,
    )


def parse_all(data: bytes) -> List[Node]:
    nodes, pos = [], 0
    while pos < len(data):
        node, pos = parse(data, pos)
        nodes.append(node)
    return nodes


def decode_oid(content: bytes) -> str:
    if not content:
        raise DerError("OID vazio")
    parts: list[int] = []
    value = 0
    for b in content:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    first = parts[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(x) for x in head + parts[1:])
