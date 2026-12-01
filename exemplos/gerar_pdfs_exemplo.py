"""Gera os PDFs de teste usados nos exemplos (requer reportlab)."""
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

pasta = Path(__file__).parent


def contrato():
    c = canvas.Canvas(str(pasta / "contrato_exemplo.pdf"), pagesize=A4, pageCompression=0)
    c.setTitle("Contrato de Exemplo")
    c.setAuthor("Grupo - Seguranca de Software")
    c.setFont("Helvetica-Bold", 16)
    c.drawString(72, 780, "CONTRATO DE PRESTACAO DE SERVICOS")
    c.setFont("Helvetica", 11)
    linhas = [
        "Pelo presente instrumento, CONTRATANTE e CONTRATADA acordam o seguinte:",
        "",
        "Clausula 1 - Objeto: desenvolvimento de um sistema de assinatura digital.",
        "Clausula 2 - Valor: R$ 1.000,00 (mil reais), pagos em parcela unica.",
        "Clausula 3 - Prazo: 30 (trinta) dias corridos a partir da assinatura.",
        "Clausula 4 - Foro: Rio Verde, Goias.",
        "",
        "Este documento e apenas um exemplo para testes da aplicacao.",
    ]
    y = 740
    for linha in linhas:
        c.drawString(72, y, linha)
        y -= 20
    c.showPage()
    c.save()


def relatorio():
    c = canvas.Canvas(str(pasta / "relatorio_exemplo.pdf"), pagesize=A4, pageCompression=0)
    c.setTitle("Relatorio de Exemplo")
    c.setFont("Helvetica-Bold", 16)
    c.drawString(72, 780, "RELATORIO MENSAL")
    c.setFont("Helvetica", 11)
    c.drawString(72, 740, "Resumo: todas as atividades previstas foram concluidas.")
    c.drawString(72, 720, "Total de horas trabalhadas: 120")
    c.showPage()
    c.setFont("Helvetica", 11)
    c.drawString(72, 780, "Pagina 2 - anexos e observacoes.")
    c.showPage()
    c.save()


if __name__ == "__main__":
    contrato()
    relatorio()
    print("PDFs de exemplo gerados em", pasta)
