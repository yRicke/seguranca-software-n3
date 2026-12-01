"""Testes da cifragem de arquivos pelo ponto de entrada da aplicação."""

import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class CifragemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporario = TemporaryDirectory()
        cls.addClassCleanup(cls.temporario.cleanup)
        cls.pasta = Path(cls.temporario.name)
        cls.ambiente = {**os.environ, "PDFSIGN_SENHA": secrets.token_urlsafe()}
        cls.chaves = cls.pasta / "chaves"
        cls.outras_chaves = cls.pasta / "outras"
        for pasta in (cls.chaves, cls.outras_chaves):
            resultado = cls.cli("gerar-chaves-cifra", "--saida", pasta)
            if resultado.returncode:
                raise AssertionError(resultado.stderr)
        cls.origem = cls.pasta / "origem.bin"
        cls.origem.write_bytes(bytes(range(256)) * 8)
        cls.pacote = cls.pasta / "arquivo.n3"
        resultado = cls.cli("cifrar", cls.origem, "--publica", cls.chaves / "publica.pem", "-o", cls.pacote)
        if resultado.returncode:
            raise AssertionError(resultado.stderr)

    @classmethod
    def cli(cls, *argumentos):
        return subprocess.run(
            [sys.executable, "-m", "pdfsign", *map(str, argumentos)],
            env=cls.ambiente,
            capture_output=True,
            text=True,
        )

    def restaurar(self, pacote, chaves, destino):
        return self.cli("decifrar", pacote, "--privada", chaves / "privada.key", "-o", destino)

    def test_restaura_bytes_com_a_chave_do_destinatario(self):
        saida = self.pasta / "restaurado.bin"
        resultado = self.restaurar(self.pacote, self.chaves, saida)
        self.assertEqual(resultado.returncode, 0, resultado.stderr)
        self.assertEqual(saida.read_bytes(), self.origem.read_bytes())

    def test_recusa_pacote_alterado_sem_gravar_saida(self):
        dados = bytearray(self.pacote.read_bytes())
        dados[-1] ^= 1
        pacote = self.pasta / "alterado.n3"
        pacote.write_bytes(dados)
        saida = self.pasta / "saida_alterado.bin"
        resultado = self.restaurar(pacote, self.chaves, saida)
        self.assertEqual(resultado.returncode, 2, resultado.stderr)
        self.assertFalse(saida.exists())

    def test_recusa_chave_de_outro_destinatario(self):
        saida = self.pasta / "saida_chave_errada.bin"
        resultado = self.restaurar(self.pacote, self.outras_chaves, saida)
        self.assertEqual(resultado.returncode, 2, resultado.stderr)
        self.assertFalse(saida.exists())

    def test_preserva_arquivo_ja_existente(self):
        saida = self.pasta / "existente.bin"
        saida.write_bytes(b"preservar")
        resultado = self.restaurar(self.pacote, self.chaves, saida)
        self.assertEqual(resultado.returncode, 2, resultado.stderr)
        self.assertEqual(saida.read_bytes(), b"preservar")
