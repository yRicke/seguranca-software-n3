"""Cifragem híbrida de arquivos com RSA-OAEP e AES-256-GCM."""

from __future__ import annotations

import os
from contextlib import suppress
from pathlib import Path
from struct import Struct

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Arquivo: cabeçalho, chave de sessão envelopada, nonce, conteúdo cifrado e tag.
MAGIA = b"N3CF"
VERSAO = 1
CABECALHO = Struct(">4sBH")
TAMANHO_NONCE = 12
TAMANHO_TAG = 16
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class CifraError(Exception):
    """Um arquivo ou uma chave não pode ser processado."""


def _gravar_novo(destino: Path, dados: bytes) -> None:
    """Cria o destino sem sobrescrever um arquivo existente."""
    descritor = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descritor, "wb") as saida:
            saida.write(dados)
    except OSError:
        destino.unlink(missing_ok=True)
        raise


def gerar_chaves(pasta: Path, senha: str) -> tuple[Path, Path]:
    if not senha:
        raise CifraError("Defina uma senha para proteger a chave privada de cifragem.")

    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dados_privados = privada.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(senha.encode("utf-8")),
    )
    dados_publicos = privada.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    pasta.mkdir(mode=0o700)
    publica_path = pasta / "publica.pem"
    privada_path = pasta / "privada.key"
    try:
        _gravar_novo(publica_path, dados_publicos)
        try:
            _gravar_novo(privada_path, dados_privados)
        except OSError:
            publica_path.unlink(missing_ok=True)
            raise
    except OSError:
        with suppress(OSError):
            pasta.rmdir()
        raise
    return publica_path, privada_path


def cifrar(origem: Path, publica_path: Path, destino: Path) -> None:
    try:
        publica = serialization.load_pem_public_key(publica_path.read_bytes())
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CifraError("A chave pública deve estar em formato PEM.") from exc
    if not isinstance(publica, rsa.RSAPublicKey) or publica.key_size < 2048:
        raise CifraError("Use uma chave pública RSA de pelo menos 2048 bits.")

    chave_aes = AESGCM.generate_key(bit_length=256)
    chave_envelopada = publica.encrypt(chave_aes, OAEP)
    nonce = os.urandom(TAMANHO_NONCE)
    metadados = CABECALHO.pack(MAGIA, VERSAO, len(chave_envelopada)) + chave_envelopada + nonce
    dados_cifrados = AESGCM(chave_aes).encrypt(nonce, origem.read_bytes(), metadados)
    _gravar_novo(destino, metadados + dados_cifrados)


def decifrar(pacote: Path, privada_path: Path, destino: Path, senha: str) -> None:
    try:
        privada = serialization.load_pem_private_key(
            privada_path.read_bytes(), senha.encode("utf-8") if senha else None
        )
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise CifraError("Chave privada PEM inválida ou senha incorreta.") from exc
    if not isinstance(privada, rsa.RSAPrivateKey) or privada.key_size < 2048:
        raise CifraError("Use uma chave privada RSA de pelo menos 2048 bits.")

    dados = pacote.read_bytes()
    if len(dados) < CABECALHO.size:
        raise CifraError("Pacote de cifragem incompleto.")
    magia, versao, tamanho_chave = CABECALHO.unpack_from(dados)
    if (magia, versao) != (MAGIA, VERSAO):
        raise CifraError("Formato ou versão de pacote não reconhecido.")

    fim_chave = CABECALHO.size + tamanho_chave
    inicio_conteudo = fim_chave + TAMANHO_NONCE
    if tamanho_chave != (privada.key_size + 7) // 8 or len(dados) < inicio_conteudo + TAMANHO_TAG:
        raise CifraError("O pacote está incompleto ou foi cifrado para outra chave.")

    try:
        chave_aes = privada.decrypt(dados[CABECALHO.size:fim_chave], OAEP)
        if len(chave_aes) != 32:
            raise ValueError("A chave de sessão precisa ter 32 bytes.")
        conteudo = AESGCM(chave_aes).decrypt(
            dados[fim_chave:inicio_conteudo], dados[inicio_conteudo:], dados[:inicio_conteudo]
        )
    except (ValueError, InvalidTag) as exc:
        raise CifraError("Chave incorreta ou pacote adulterado.") from exc

    _gravar_novo(destino, conteudo)
