"""Testes de ponta a ponta. Executar com:  python -m unittest discover -s tests -v

Requer ``reportlab`` (apenas para gerar PDFs de teste): pip install -r requirements-dev.txt
"""

import datetime as dt
import io
import tempfile
import unittest
from pathlib import Path

import pikepdf
from reportlab.pdfgen import canvas

from pdfsign import certs, signer, tamper, trust, validator

SENHA = "senha-de-teste"


def criar_pdf(caminho: Path, *, formulario: bool = False, xref_stream: bool = False) -> Path:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pageCompression=0)
    c.drawString(72, 750, "Contrato de prestacao de servicos")
    c.drawString(72, 730, "Valor total: R$ 1.000,00")
    if formulario:
        c.acroForm.textfield(name="campo", x=72, y=600, width=200, height=20, value="existente")
    c.showPage()
    c.save()
    dados = buf.getvalue()
    if xref_stream:
        pdf = pikepdf.open(io.BytesIO(dados))
        out = io.BytesIO()
        pdf.save(out, object_stream_mode=pikepdf.ObjectStreamMode.generate)
        dados = out.getvalue()
    caminho.write_bytes(dados)
    return caminho


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        chave, cert = certs.gerar_certificado("Aluno Teste", organizacao="Turma", bits=2048, dias=30)
        cls.ident = certs.Identidade(chave, cert, [])
        cls.cert = cert

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def assinar(self, nome="doc", ident=None, **kw):
        entrada = criar_pdf(self.dir / f"{nome}.pdf", **{k: kw.pop(k) for k in ("formulario", "xref_stream") if k in kw})
        saida = self.dir / f"{nome}_assinado.pdf"
        signer.assinar_pdf(entrada, saida, ident or self.ident, **kw)
        return entrada, saida


class TestCertificados(Base):
    def test_chave_minima_2048(self):
        with self.assertRaises(certs.CertError):
            certs.gerar_certificado("Fraco", bits=1024)

    def test_certificado_autoassinado_e_validade(self):
        c = self.cert
        self.assertEqual(c.subject, c.issuer)
        self.assertTrue(trust.eh_autoassinado(c))
        self.assertEqual(c.public_key().key_size, 2048)
        self.assertEqual((c.not_valid_after_utc - c.not_valid_before_utc).days, 30)

    def test_exportar_e_recarregar(self):
        chave, cert = certs.gerar_certificado("Exporta")
        arqs = certs.exportar(chave, cert, self.dir, "exporta", SENHA)
        self.assertNotIn(b"PRIVATE KEY", arqs["pem"].read_bytes())      # PEM é só público
        ident = certs.carregar_identidade(arqs["p12"], SENHA)
        self.assertEqual(ident.certificado, cert)
        with self.assertRaises(certs.CertError):
            certs.carregar_identidade(arqs["p12"], "senha errada")


class TestAssinatura(Base):
    def test_assinar_e_validar(self):
        entrada, saida = self.assinar("basico", motivo="Teste", local="Rio Verde")
        original = entrada.read_bytes()
        assinado = saida.read_bytes()
        self.assertEqual(assinado[: len(original)], original)            # original preservado
        rel = validator.validar_pdf(saida)
        self.assertEqual(len(rel.assinaturas), 1)
        s = rel.assinaturas[0]
        self.assertTrue(s.cripto_valida)
        self.assertTrue(s.cobre_documento)
        self.assertEqual(s.integridade, "OK")
        self.assertEqual(s.motivo, "Teste")
        self.assertEqual(s.confianca.status, trust.AUTOASSINADO)
        self.assertTrue(rel.tudo_ok)

    def test_pdf_com_xref_stream(self):
        entrada, saida = self.assinar("xs", xref_stream=True)
        self.assertIn(b"/Type /XRef", entrada.read_bytes())               # original usa xref stream
        self.assertIn(b"/Type /XRef", saida.read_bytes()[len(entrada.read_bytes()):])  # revisão também
        self.assertEqual(len(pikepdf.open(saida).pages), 1)
        self.assertTrue(validator.validar_pdf(saida).tudo_ok)

    def test_pdf_com_formulario_existente(self):
        _, saida = self.assinar("form", formulario=True)
        pdf = pikepdf.open(saida)
        nomes = [str(f.get("/T")) for f in pdf.Root.AcroForm.Fields]
        self.assertIn("campo", nomes)
        self.assertEqual(len(nomes), 2)
        self.assertTrue(validator.validar_pdf(saida).tudo_ok)

    def test_assinatura_visivel(self):
        _, saida = self.assinar("vis", visivel=True, motivo="Aprovação")
        self.assertTrue(validator.validar_pdf(saida).tudo_ok)
        self.assertIn(b"/AP", saida.read_bytes())

    def test_segunda_assinatura_nao_invalida_a_primeira(self):
        _, primeira = self.assinar("dupla")
        segunda = self.dir / "dupla_2.pdf"
        signer.assinar_pdf(primeira, segunda, self.ident, motivo="Segunda")
        rel = validator.validar_pdf(segunda)
        self.assertEqual(len(rel.assinaturas), 2)
        a, b = rel.assinaturas
        self.assertTrue(a.cripto_valida and b.cripto_valida)
        self.assertFalse(a.cobre_documento)
        self.assertTrue(a.revisao_posterior.somente_assinaturas, a.revisao_posterior)
        self.assertEqual(a.alterado_apos_assinatura, False)
        self.assertTrue(b.cobre_documento)

    def test_pdf_nao_assinado(self):
        rel = validator.validar_pdf(criar_pdf(self.dir / "limpo.pdf"))
        self.assertFalse(rel.tem_assinaturas)


class TestIntegridade(Base):
    def test_alteracao_de_bytes_invalida_assinatura(self):
        _, saida = self.assinar("tb")
        adulterado = self.dir / "tb_adulterado.pdf"
        tamper.adulterar(saida, adulterado, "bytes")
        s = validator.validar_pdf(adulterado).assinaturas[0]
        self.assertFalse(s.hash_confere)
        self.assertFalse(s.cripto_valida)
        self.assertEqual(s.integridade, "INVALIDA")

    def test_revisao_incremental_detectada(self):
        _, saida = self.assinar("ti")
        adulterado = self.dir / "ti_adulterado.pdf"
        tamper.adulterar(saida, adulterado, "incremental")
        self.assertEqual(len(pikepdf.open(adulterado).pages), 1)         # continua um PDF válido
        s = validator.validar_pdf(adulterado).assinaturas[0]
        self.assertTrue(s.cripto_valida)                                 # bytes assinados intactos...
        self.assertFalse(s.cobre_documento)
        self.assertTrue(s.alterado_apos_assinatura)                      # ...mas houve alteração depois
        self.assertEqual(s.integridade, "COMPROMETIDA")
        self.assertTrue(any("/Contents" in a for a in s.revisao_posterior.alteracoes))

    def test_bytes_anexados_sem_objetos_sao_detectados(self):
        _, saida = self.assinar("lixo")
        arq = self.dir / "lixo_adulterado.pdf"
        arq.write_bytes(saida.read_bytes() + b"conteudo estranho\n")
        s = validator.validar_pdf(arq).assinaturas[0]
        self.assertEqual(s.integridade, "COMPROMETIDA")

    def test_troca_do_certificado_invalida(self):
        """Substituir o CMS por outro assinante não pode passar despercebido."""
        _, saida = self.assinar("troca")
        chave2, cert2 = certs.gerar_certificado("Impostor")
        outra = certs.Identidade(chave2, cert2, [])
        _, saida2 = self.assinar("troca2", ident=outra)
        d1, d2 = saida.read_bytes(), saida2.read_bytes()
        i1, i2 = d1.index(b"/Contents <") + 11, d2.index(b"/Contents <") + 11
        n = 2 * signer.TAMANHO_ASSINATURA
        frank = d1[:i1] + d2[i2 : i2 + n] + d1[i1 + n :]
        arq = self.dir / "troca_frank.pdf"
        arq.write_bytes(frank)
        self.assertFalse(validator.validar_pdf(arq).assinaturas[0].cripto_valida)


class TestConfianca(Base):
    def test_ancora_torna_confiavel(self):
        _, saida = self.assinar("conf")
        sem = validator.validar_pdf(saida).assinaturas[0]
        com = validator.validar_pdf(saida, [self.cert]).assinaturas[0]
        self.assertEqual(sem.confianca.status, trust.AUTOASSINADO)
        self.assertEqual(com.confianca.status, trust.CONFIAVEL)
        self.assertTrue(sem.cripto_valida and com.cripto_valida)         # confiança != validade

    def test_cadeia_com_ac(self):
        ac_chave, ac_cert = certs.gerar_certificado("AC Teste", eh_ac=True, dias=60)
        ac = certs.Identidade(ac_chave, ac_cert, [])
        k, c = certs.gerar_certificado("Usuario da AC", emissor=ac)
        ident = certs.Identidade(k, c, [ac_cert])
        _, saida = self.assinar("cadeia", ident=ident)

        sem = validator.validar_pdf(saida).assinaturas[0]
        self.assertTrue(sem.cripto_valida)
        self.assertEqual(sem.confianca.status, trust.SEM_CADEIA)          # AC raiz não confiável

        com = validator.validar_pdf(saida, [ac_cert]).assinaturas[0]
        self.assertEqual(com.confianca.status, trust.CONFIAVEL)

    def test_emissor_desconhecido(self):
        ac_chave, ac_cert = certs.gerar_certificado("AC Oculta", eh_ac=True)
        ac = certs.Identidade(ac_chave, ac_cert, [])
        k, c = certs.gerar_certificado("Usuario", emissor=ac)
        _, saida = self.assinar("semac", ident=certs.Identidade(k, c, []))   # AC não embutida
        s = validator.validar_pdf(saida).assinaturas[0]
        self.assertTrue(s.cripto_valida)
        self.assertEqual(s.confianca.status, trust.SEM_CADEIA)

    def test_certificado_expirado_na_assinatura(self):
        passado = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)
        k, c = certs.gerar_certificado("Expirado", inicio=passado, dias=30)
        _, saida = self.assinar("exp", ident=certs.Identidade(k, c, []))
        s = validator.validar_pdf(saida).assinaturas[0]
        self.assertTrue(s.cripto_valida)
        self.assertFalse(s.certificado_valido_na_assinatura)
        self.assertTrue(s.certificado_expirado_hoje)


if __name__ == "__main__":
    unittest.main()
