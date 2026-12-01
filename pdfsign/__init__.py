"""pdfsign - assinatura e validação digital de PDFs (PKI / X.509 / CMS).

Módulos:
    certs      geração e exportação de certificados X.509 (RSA >= 2048 bits)
    pdfio      leitura da estrutura do PDF e escrita de atualização incremental
    signer     assinatura digital (adbe.pkcs7.detached, ISO 32000)
    der / cms  leitor mínimo de ASN.1 DER/BER e de CMS SignedData (PKCS#7)
    trust      construção da cadeia e avaliação de confiança do certificado
    validator  validação criptográfica + detecção de alterações
    tamper     utilitário de demonstração para adulterar um PDF assinado
    cli        interface de linha de comando
"""

__version__ = "1.0.0"
