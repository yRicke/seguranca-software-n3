"""Interface de linha de comando: ``python -m pdfsign <comando>``."""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives import serialization

from . import __version__, certs, hibrida, signer, tamper, trust, validator

PASTA_CONFIAVEIS = Path("confiaveis")


# --------------------------------------------------------------------------
# Apresentação
# --------------------------------------------------------------------------
class Cor:
    ativa = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    @classmethod
    def _c(cls, codigo: str, texto: str) -> str:
        return f"\033[{codigo}m{texto}\033[0m" if cls.ativa else texto

    verde = classmethod(lambda cls, t: cls._c("32;1", t))
    vermelho = classmethod(lambda cls, t: cls._c("31;1", t))
    amarelo = classmethod(lambda cls, t: cls._c("33;1", t))
    negrito = classmethod(lambda cls, t: cls._c("1", t))


def _fmt_data(d: Optional[dt.datetime]) -> str:
    return d.astimezone(dt.timezone.utc).strftime("%d/%m/%Y %H:%M:%S UTC") if d else "—"


def _senha(args_senha: Optional[str], prompt: str, confirmar: bool = False) -> str:
    if args_senha is not None:
        return args_senha
    env = os.environ.get("PDFSIGN_SENHA")
    if env is not None:
        return env
    s = getpass.getpass(prompt)
    if confirmar and s != getpass.getpass("Confirme a senha: "):
        raise SystemExit("As senhas não coincidem.")
    return s


# --------------------------------------------------------------------------
# Comandos
# --------------------------------------------------------------------------
def cmd_gerar_cert(a) -> int:
    emissor = None
    if a.emissor:
        emissor = certs.carregar_identidade(
            Path(a.emissor), _senha(a.senha_emissor, "Senha do .p12 da AC emissora: ")
        )
    inicio = None
    if a.inicio:
        inicio = dt.datetime.strptime(a.inicio, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)

    print(f"Gerando par de chaves RSA de {a.bits} bits...")
    chave, cert = certs.gerar_certificado(
        a.nome, organizacao=a.org, unidade=a.unidade, pais=a.pais, estado=a.estado,
        cidade=a.cidade, email=a.email, bits=a.bits, dias=a.dias, inicio=inicio,
        eh_ac=a.ac, emissor=emissor,
    )
    senha = _senha(a.senha, "Defina uma senha para proteger a chave privada (.p12): ", confirmar=True)
    base = a.arquivo or _slug(a.nome)
    cadeia = [emissor.certificado] if emissor else None
    caminhos = certs.exportar(chave, cert, Path(a.saida), base, senha, cadeia)

    print(Cor.verde("Certificado gerado com sucesso."))
    _imprimir_certificado(validator.info_certificado(cert))
    print("\nArquivos:")
    print(f"  {caminhos['p12']}  (PRIVADO — chave + certificado, protegido por senha; não publique)")
    print(f"  {caminhos['pem']}  (público, PEM)")
    print(f"  {caminhos['cer']}  (público, DER)")
    return 0


def cmd_info_cert(a) -> int:
    caminho = Path(a.arquivo)
    if caminho.suffix.lower() in (".p12", ".pfx"):
        cert = certs.carregar_identidade(caminho, _senha(a.senha, "Senha do .p12: ")).certificado
    else:
        cert = certs.carregar_certificado_publico(caminho)
    _imprimir_certificado(validator.info_certificado(cert))
    return 0


def cmd_assinar(a) -> int:
    ident = certs.carregar_identidade(Path(a.cert), _senha(a.senha, "Senha do certificado (.p12): "))
    entrada = Path(a.pdf)
    saida = Path(a.saida) if a.saida else entrada.with_name(entrada.stem + "_assinado.pdf")
    posicao = tuple(float(x) for x in a.posicao.split(",")) if a.posicao else (36, 36, 260, 70)
    if len(posicao) != 4:
        raise SystemExit("--posicao deve ter 4 valores: x,y,largura,altura")
    r = signer.assinar_pdf(
        entrada, saida, ident, motivo=a.motivo, local=a.local, contato=a.contato,
        visivel=a.visivel, pagina=a.pagina, posicao=posicao,  # type: ignore[arg-type]
    )
    print(Cor.verde("PDF assinado digitalmente."))
    print(f"  Arquivo de saída : {r.saida}")
    print(f"  Tamanho          : {r.tamanho_original} -> {r.tamanho_final} bytes (original preservado)")
    print(f"  ByteRange        : {list(r.byte_range)}")
    print(f"  SHA-256 assinado : {r.hash_hex}")
    print(f"  Assinante        : {certs.nome_legivel(ident.certificado.subject)}")
    return 0


def cmd_validar(a) -> int:
    ancoras = _carregar_ancoras(a.confiar, a.sistema)
    try:
        rel = validator.validar_pdf(Path(a.pdf), ancoras)
    except FileNotFoundError:
        print(f"Arquivo não encontrado: {a.pdf}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(_relatorio_json(rel), ensure_ascii=False, indent=2, default=str))
    else:
        _imprimir_relatorio(rel, len(ancoras))
    if not rel.tem_assinaturas:
        return 2
    return 0 if rel.tudo_ok else 1


def cmd_adulterar(a) -> int:
    entrada = Path(a.pdf)
    saida = Path(a.saida) if a.saida else entrada.with_name(entrada.stem + "_adulterado.pdf")
    descricao = tamper.adulterar(entrada, saida, a.modo)
    print(Cor.amarelo("PDF adulterado (somente para demonstração)."))
    print(f"  Modo   : {a.modo}")
    print(f"  Efeito : {descricao}")
    print(f"  Saída  : {saida}")
    return 0


def cmd_gerar_chaves_cifra(a) -> int:
    senha = _senha(None, "Defina uma senha para a chave privada de cifragem: ", confirmar=True)
    publica, privada = hibrida.gerar_chaves(a.saida, senha)
    print(f"Chave pública: {publica}")
    print(f"Chave privada: {privada}")
    return 0


def cmd_cifrar(a) -> int:
    hibrida.cifrar(a.arquivo, a.publica, a.saida)
    print(f"Arquivo cifrado: {a.saida}")
    return 0


def cmd_decifrar(a) -> int:
    senha = _senha(None, "Senha da chave privada (Enter se estiver sem senha): ")
    hibrida.decifrar(a.pacote, a.privada, a.saida, senha)
    print(f"Arquivo restaurado: {a.saida}")
    return 0


def cmd_confiar(a) -> int:
    cert = certs.carregar_certificado_publico(Path(a.certificado))
    PASTA_CONFIAVEIS.mkdir(exist_ok=True)
    destino = PASTA_CONFIAVEIS / (Path(a.certificado).stem + ".pem")
    destino.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(Cor.verde("Certificado adicionado ao repositório de confiança:"), destino)
    print("  Titular:", certs.nome_legivel(cert.subject))
    return 0


# --------------------------------------------------------------------------
# Impressão do relatório de validação
# --------------------------------------------------------------------------
def _imprimir_certificado(c: validator.InfoCertificado, recuo: str = "  ") -> None:
    print(f"{recuo}Titular        : {c.titular}")
    print(f"{recuo}Emissor        : {c.emissor}" + ("   (autoassinado)" if c.autoassinado else ""))
    print(f"{recuo}Nº de série    : {c.numero_serie}")
    print(f"{recuo}Válido de      : {_fmt_data(c.valido_de)}")
    print(f"{recuo}Válido até     : {_fmt_data(c.valido_ate)}")
    print(f"{recuo}Chave pública  : {c.algoritmo_chave}")
    print(f"{recuo}Assin. cert.   : {c.algoritmo_assinatura}")
    print(f"{recuo}Uso da chave   : {', '.join(c.usos) or '—'}" + ("  | AC (CA:TRUE)" if c.eh_ac else ""))
    print(f"{recuo}SHA-256        : {c.sha256}")


def _imprimir_relatorio(rel: validator.Relatorio, n_ancoras: int) -> None:
    linha = "─" * 72
    print(f"Arquivo: {rel.arquivo}  ({rel.tamanho} bytes)")
    print(f"Âncoras de confiança carregadas: {n_ancoras}")
    if not rel.tem_assinaturas:
        print(Cor.amarelo("\nNenhuma assinatura digital encontrada neste documento."))
        return
    print(f"Assinaturas digitais encontradas: {len(rel.assinaturas)}")

    for s in rel.assinaturas:
        print(f"\n{linha}\n{Cor.negrito(f'ASSINATURA #{s.indice}')}   ByteRange = {list(s.byte_range)}\n{linha}")
        if s.erro:
            print(Cor.vermelho("  Não foi possível verificar esta assinatura: ") + s.erro)
            continue
        if s.nome:
            print(f"  Assinante declarado : {s.nome}")
        if s.motivo:
            print(f"  Motivo              : {s.motivo}")
        if s.local:
            print(f"  Local               : {s.local}")
        print(f"  Formato             : {s.subfiltro or '—'} | hash {s.algoritmo_hash} | {s.algoritmo_assinatura}")
        print(f"  Data da assinatura  : {_fmt_data(s.horario_assinatura)}")

        # 1) criptografia ---------------------------------------------------
        ok = s.cripto_valida
        marca = Cor.verde("VÁLIDA") if ok else Cor.vermelho("INVÁLIDA")
        print(f"\n  [1] ASSINATURA CRIPTOGRÁFICA: {marca}")
        print(f"      hash calculado agora   : {s.hash_calculado}")
        print(f"      hash assinado (origem) : {s.hash_assinado}")
        if s.hash_confere:
            print("      -> hashes IGUAIS: os bytes cobertos pela assinatura não foram modificados.")
        else:
            print(Cor.vermelho("      -> hashes DIFERENTES: o conteúdo coberto foi modificado após a assinatura."))
        if s.assinatura_confere and s.hash_confere:
            print("      -> a assinatura confere com a chave pública do certificado do assinante.")
        elif s.assinatura_confere:
            print("      -> a assinatura em si é autêntica (confere com a chave pública), porém foi feita")
            print("         sobre o hash do documento ORIGINAL, que não é mais o hash do arquivo atual.")
        else:
            print(Cor.vermelho(f"      -> assinatura NÃO confere: {s.detalhe_cripto}"))

        # 2) integridade ------------------------------------------------------
        print(f"\n  [2] INTEGRIDADE DO DOCUMENTO: ", end="")
        if not s.hash_confere:
            print(Cor.vermelho("COMPROMETIDA — bytes dentro da área assinada foram modificados"))
        elif s.cobre_documento:
            print(Cor.verde("ÍNTEGRO") + "  (a assinatura cobre o arquivo inteiro)")
        else:
            rev = s.revisao_posterior
            extra = rev.bytes_extras if rev else "?"
            if rev and rev.somente_assinaturas:
                print(Cor.amarelo("REVISÃO POSTERIOR (apenas novas assinaturas)"))
                print(f"      {extra} byte(s) após a área assinada, contendo {rev.novas_assinaturas} nova(s) assinatura(s).")
            else:
                print(Cor.vermelho("COMPROMETIDA — alterações após a assinatura"))
                print(f"      {extra} byte(s) foram acrescentados depois da área assinada:")
                for alt in (rev.alteracoes if rev else []):
                    print(f"        • {alt}")
        if not ok:
            print(Cor.vermelho("      (assinatura inválida: não há garantia sobre nenhuma parte do conteúdo)"))

        # 3) confiança --------------------------------------------------------
        conf = s.confianca
        if conf:
            cor = Cor.verde if conf.status == trust.CONFIAVEL else Cor.amarelo
            print(f"\n  [3] CONFIANÇA DO CERTIFICADO: {cor(conf.rotulo)}")
            for msg in conf.mensagens:
                print(f"      -> {msg}")
            if len(conf.cadeia) > 1 or conf.ancora:
                print("      cadeia: " + "  ->  ".join(_cn(c) for c in conf.cadeia))
            print("      (revogação/LCR/OCSP não é consultada)")

        # certificado -------------------------------------------------------------
        if s.certificado:
            print("\n  CERTIFICADO DO ASSINANTE")
            _imprimir_certificado(s.certificado, "    ")
            if s.certificado_valido_na_assinatura is not None:
                txt = "SIM" if s.certificado_valido_na_assinatura else Cor.vermelho("NÃO")
                print(f"    Válido na data da assinatura: {txt}")
            if s.certificado_expirado_hoje:
                print(Cor.amarelo("    Atenção: o certificado está fora do período de validade na data de hoje."))
        for aviso in s.avisos:
            print(f"  ⚠ {aviso}")

    # resumo ----------------------------------------------------------------------
    print(f"\n{'═' * 72}")
    if rel.tudo_ok:
        print(Cor.verde("RESULTADO: assinatura(s) válida(s) e documento íntegro."))
    else:
        invalidas = [s.indice for s in rel.assinaturas if s.integridade == "INVALIDA"]
        comprometidas = [s.indice for s in rel.assinaturas if s.integridade == "COMPROMETIDA"]
        if invalidas:
            print(Cor.vermelho(f"RESULTADO: assinatura(s) INVÁLIDA(S): #{', #'.join(map(str, invalidas))} — documento ALTERADO."))
        if comprometidas:
            print(Cor.vermelho(f"RESULTADO: assinatura(s) válida(s) porém documento ALTERADO após a assinatura: #{', #'.join(map(str, comprometidas))}."))
    print("Obs.: a confiança do certificado é avaliada separadamente da validade da assinatura.")


def _cn(cert) -> str:
    from cryptography.x509.oid import NameOID

    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else cert.subject.rfc4514_string()


def _relatorio_json(rel: validator.Relatorio) -> dict:
    def sig(s: validator.ResultadoAssinatura) -> dict:
        return {
            "indice": s.indice,
            "byte_range": list(s.byte_range),
            "erro": s.erro,
            "assinante": s.nome,
            "subfiltro": s.subfiltro,
            "algoritmo_hash": s.algoritmo_hash,
            "criptograficamente_valida": s.cripto_valida,
            "hash_confere": s.hash_confere,
            "assinatura_confere": s.assinatura_confere,
            "cobre_documento": s.cobre_documento,
            "alterado_apos_assinatura": s.alterado_apos_assinatura,
            "alteracoes_posteriores": s.revisao_posterior.alteracoes if s.revisao_posterior else [],
            "integridade": s.integridade,
            "confianca": s.confianca.status if s.confianca else None,
            "certificado": s.certificado.__dict__ if s.certificado else None,
            "avisos": s.avisos,
        }

    return {"arquivo": rel.arquivo, "tudo_ok": rel.tudo_ok, "assinaturas": [sig(s) for s in rel.assinaturas]}


def _carregar_ancoras(arquivos: Optional[List[str]], sistema: bool):
    return trust.carregar_ancoras(
        arquivos=[Path(a) for a in (arquivos or [])], pastas=[PASTA_CONFIAVEIS], sistema=sistema
    )


def _slug(texto: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in texto.strip().lower()).strip("_") or "certificado"


# --------------------------------------------------------------------------
# Menu interativo (útil na apresentação)
# --------------------------------------------------------------------------
def menu() -> int:
    def ask(msg: str, padrao: str = "") -> str:
        v = input(f"{msg}{f' [{padrao}]' if padrao else ''}: ").strip()
        return v or padrao

    while True:
        print(f"\n=== pdfsign {__version__} — Assinatura Digital de PDF ===")
        print(" 1) Gerar certificado digital")
        print(" 2) Assinar um PDF")
        print(" 3) Validar um PDF assinado")
        print(" 4) Adulterar um PDF assinado (demonstração)")
        print(" 5) Marcar um certificado como confiável")
        print(" 6) Gerar chaves RSA para cifragem")
        print(" 7) Cifrar um arquivo")
        print(" 8) Decifrar um arquivo")
        print(" 0) Sair")
        op = ask("Opção")
        try:
            if op == "1":
                argv = ["gerar-cert", "--nome", ask("Nome do titular (CN)")]
                org = ask("Organização (opcional)")
                if org:
                    argv += ["--org", org]
                argv += ["--pais", ask("País", "BR"), "--dias", ask("Validade em dias", "365"),
                         "--bits", ask("Bits RSA", "2048"), "--saida", ask("Pasta de saída", "certificados")]
                main(argv)
            elif op == "2":
                main(["assinar", ask("Caminho do PDF"), "--cert", ask("Caminho do .p12"),
                      "--motivo", ask("Motivo", "Assinatura de documento"),
                      *(["--visivel"] if ask("Assinatura visível? (s/n)", "n").lower() == "s" else [])])
            elif op == "3":
                main(["validar", ask("Caminho do PDF assinado")])
            elif op == "4":
                main(["adulterar", ask("Caminho do PDF assinado"), "--modo", ask("Modo (bytes/incremental)", "bytes")])
            elif op == "5":
                main(["confiar", ask("Caminho do certificado público (.pem/.cer)")])
            elif op == "6":
                main(["gerar-chaves-cifra", "--saida", ask("Pasta nova", "chaves-cifra")])
            elif op == "7":
                main(["cifrar", ask("Arquivo de origem"), "--publica", ask("Chave pública PEM"),
                      "-o", ask("Novo arquivo cifrado")])
            elif op == "8":
                main(["decifrar", ask("Pacote cifrado"), "--privada", ask("Chave privada PEM"),
                      "-o", ask("Novo arquivo restaurado")])
            elif op == "0":
                return 0
        except SystemExit:
            pass
        except (certs.CertError, signer.SignError, tamper.TamperError, OSError, ValueError) as exc:
            print(Cor.vermelho(f"Erro: {exc}"))


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------
def construir_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pdfsign",
        description="Assinatura digital de PDFs e cifragem híbrida de arquivos.",
    )
    p.add_argument("--versao", action="version", version=f"pdfsign {__version__}")
    sub = p.add_subparsers(dest="comando")

    g = sub.add_parser("gerar-cert", help="gera chaves RSA e certificado X.509 autoassinado")
    g.add_argument("--nome", required=True, help="nome comum (CN) do titular")
    g.add_argument("--org", help="organização (O)")
    g.add_argument("--unidade", help="unidade organizacional (OU)")
    g.add_argument("--pais", default="BR", help="país, 2 letras (C) [BR]")
    g.add_argument("--estado", help="estado (ST)")
    g.add_argument("--cidade", help="cidade (L)")
    g.add_argument("--email", help="e-mail")
    g.add_argument("--bits", type=int, default=2048, help="tamanho da chave RSA (mínimo 2048) [2048]")
    g.add_argument("--dias", type=int, default=365, help="validade em dias [365]")
    g.add_argument("--inicio", help="início da validade AAAA-MM-DD [agora]")
    g.add_argument("--saida", default="certificados", help="pasta de saída [certificados]")
    g.add_argument("--arquivo", help="nome-base dos arquivos gerados")
    g.add_argument("--senha", help="senha do .p12 (prefira digitar no prompt ou usar PDFSIGN_SENHA)")
    g.add_argument("--ac", action="store_true", help="gera uma Autoridade Certificadora (CA:TRUE)")
    g.add_argument("--emissor", help=".p12 de uma AC para emitir este certificado (em vez de autoassinar)")
    g.add_argument("--senha-emissor", help="senha do .p12 da AC")
    g.set_defaults(func=cmd_gerar_cert)

    i = sub.add_parser("info-cert", help="mostra os dados de um certificado (.pem/.cer/.p12)")
    i.add_argument("arquivo")
    i.add_argument("--senha")
    i.set_defaults(func=cmd_info_cert)

    s = sub.add_parser("assinar", help="assina digitalmente um PDF")
    s.add_argument("pdf")
    s.add_argument("--cert", required=True, help="arquivo .p12/.pfx com a chave privada")
    s.add_argument("-o", "--saida", help="PDF de saída [<nome>_assinado.pdf]")
    s.add_argument("--senha")
    s.add_argument("--motivo")
    s.add_argument("--local")
    s.add_argument("--contato")
    s.add_argument("--visivel", action="store_true", help="adiciona carimbo visual (a validade vem do CMS)")
    s.add_argument("--pagina", type=int, default=1, help="página do carimbo visual [1]")
    s.add_argument("--posicao", help="x,y,largura,altura do carimbo em pontos [36,36,260,70]")
    s.set_defaults(func=cmd_assinar)

    v = sub.add_parser("validar", help="valida as assinaturas de um PDF")
    v.add_argument("pdf")
    v.add_argument("--confiar", action="append", metavar="CERT", help="certificado (.pem/.cer) a tratar como confiável; repetível")
    v.add_argument("--sistema", action="store_true", help="também confia nas ACs raiz do sistema operacional")
    v.add_argument("--json", action="store_true", help="saída em JSON")
    v.set_defaults(func=cmd_validar)

    ad = sub.add_parser("adulterar", help="(demonstração) altera um PDF assinado")
    ad.add_argument("pdf")
    ad.add_argument("--modo", choices=["bytes", "incremental"], default="bytes")
    ad.add_argument("-o", "--saida")
    ad.set_defaults(func=cmd_adulterar)

    c = sub.add_parser("confiar", help=f"adiciona um certificado público à pasta '{PASTA_CONFIAVEIS}/'")
    c.add_argument("certificado")
    c.set_defaults(func=cmd_confiar)

    k = sub.add_parser("gerar-chaves-cifra", help="gera um par RSA dedicado à cifragem")
    k.add_argument("--saida", type=Path, default=Path("chaves-cifra"), help="pasta nova para as chaves")
    k.set_defaults(func=cmd_gerar_chaves_cifra)

    e = sub.add_parser("cifrar", help="cifra um arquivo com a chave pública do destinatário")
    e.add_argument("arquivo", type=Path)
    e.add_argument("--publica", type=Path, required=True, help="chave pública RSA em PEM")
    e.add_argument("-o", "--saida", type=Path, required=True, help="novo arquivo cifrado")
    e.set_defaults(func=cmd_cifrar)

    d = sub.add_parser("decifrar", help="restaura um arquivo com a chave privada do destinatário")
    d.add_argument("pacote", type=Path)
    d.add_argument("--privada", type=Path, required=True, help="chave privada RSA em PEM")
    d.add_argument("-o", "--saida", type=Path, required=True, help="novo arquivo restaurado")
    d.set_defaults(func=cmd_decifrar)

    m = sub.add_parser("menu", help="menu interativo")
    m.set_defaults(func=lambda a: menu())
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = construir_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        return menu() if sys.stdin.isatty() else (parser.print_help() or 0)
    try:
        return args.func(args)
    except (certs.CertError, signer.SignError, tamper.TamperError, hibrida.CifraError, OSError) as exc:
        print(Cor.vermelho(f"Erro: {exc}"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
