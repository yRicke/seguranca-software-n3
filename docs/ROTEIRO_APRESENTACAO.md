# Roteiro de gravação — assinatura digital de PDFs

O vídeo tem três blocos: contextualização e geração do certificado, assinatura e verificação externa, e validação com teste de integridade. Cada integrante apresenta seu bloco e abre os arquivos de código correspondentes. A divisão abaixo é uma sugestão para o trio registrado no README.

| Integrante | O que apresentar | Código para mostrar |
| --- | --- | --- |
| Luiz Eduardo | Objetivo, bibliotecas, geração de um certificado novo e exportação | [`certs.py`](../pdfsign/certs.py) |
| Henrique | Assinatura do PDF, estrutura da assinatura e painel do Adobe Acrobat Reader | [`signer.py`](../pdfsign/signer.py), [`pdfio.py`](../pdfsign/pdfio.py) |
| Marcus | Validação, dados e confiança do certificado, edição do PDF e nova verificação | [`validator.py`](../pdfsign/validator.py), [`cms.py`](../pdfsign/cms.py), [`trust.py`](../pdfsign/trust.py) e [`tamper.py`](../pdfsign/tamper.py) |

## Antes de gravar

1. Em um clone limpo, siga a [instalação do README](../README.md#instalação). Execute os comandos abaixo na raiz do repositório, na ordem indicada. Eles funcionam em PowerShell e Bash. No Windows, você pode substituir `python` por `.\.venv\Scripts\python.exe` se o ambiente virtual estiver sem ativação.
2. Abra o editor de código e o Adobe Acrobat Reader. Aumente a fonte do terminal para que o resultado da validação fique legível na gravação.
3. Faça um ensaio completo. Se o terminal já tiver uma demonstração anterior, use outro nome em `--arquivo` e ajuste o caminho do `.p12` no comando de assinatura.

## 1. Contextualizar e gerar o certificado — Luiz Eduardo

Apresente a aplicação de linha de comando em Python. A biblioteca `cryptography` gera chaves RSA e certificados X.509 e realiza as operações criptográficas. A `pikepdf` lê a estrutura do PDF. A assinatura permite verificar a integridade dos dados e a relação da assinatura com a chave pública exibida no certificado.

```powershell
python -m pdfsign gerar-cert --nome "Equipe Seguranca N3" --org "UniRV" --pais BR --estado GO --cidade "Rio Verde" --bits 2048 --dias 365 --arquivo gravacao
```

Mostre o titular, o emissor e a validade escolhida. Neste exemplo, o próprio titular assina o seu certificado. O X.509 associa a chave pública às informações do titular e da validade. Em `gerar_certificado`, mostre a criação da chave RSA e a montagem do certificado. Em `exportar`, mostre onde são gravados o certificado público (`.pem` e `.cer`) e a identidade privada protegida por senha (`.p12`). Digite a senha no prompt oculto.

## 2. Assinar o PDF e abrir no Acrobat — Henrique

```powershell
python -m pdfsign assinar exemplos/contrato_exemplo.pdf --cert certificados/gravacao.p12 --motivo "Demonstracao do trabalho" --visivel --posicao "36,90,260,70" -o certificados/gravacao_assinado.pdf
```

Em `assinar_pdf`, mostre como a atualização incremental preserva os bytes do PDF original. A entrada `/ByteRange` delimita os trechos usados para calcular o SHA-256. A chave privada assina os atributos CMS que contêm o resumo. O bloco CMS, com a assinatura e o X.509, fica incorporado em `/Contents`. O campo reservado para o CMS fica fora dos trechos cobertos.

Abra `certificados/gravacao_assinado.pdf` no Acrobat, acesse o painel **Assinaturas** e mostre a assinatura e as propriedades do certificado. Se o Acrobat exibir um aviso de identidade desconhecida, explique que o certificado da demonstração é autoassinado e a confiança depende da configuração do verificador.

## 3. Validar na aplicação e demonstrar a alteração — Marcus

```powershell
python -m pdfsign validar certificados/gravacao_assinado.pdf
```

Mostre **VÁLIDA**, **ÍNTEGRO** e **AUTOASSINADO**. Exiba titular, emissor, número de série e período de validade do certificado. Em `validator.py`, mostre `_validar_uma`. Em `cms.py`, mostre `verify_signer` recalculando o resumo dos bytes cobertos, comparando com o `messageDigest` e verificando o CMS com a chave pública. Em `trust.py`, a função `avaliar` consulta as âncoras de confiança.

### Alteração de conteúdo após a assinatura

```powershell
python -m pdfsign adulterar certificados/gravacao_assinado.pdf --modo incremental -o certificados/gravacao_revisao.pdf
python -m pdfsign validar certificados/gravacao_revisao.pdf
```

Mostre a tarja vermelha adicionada à primeira página. A assinatura criptográfica continua **VÁLIDA** para a revisão assinada. A aplicação exibe **INTEGRIDADE COMPROMETIDA** e identifica a alteração de conteúdo na revisão posterior. Abra `_revisao_incremental` em `tamper.py` e `_analisar_revisao_posterior` em `validator.py`.

### Confirmação adicional — alteração dos bytes assinados

```powershell
python -m pdfsign adulterar certificados/gravacao_assinado.pdf --modo bytes -o certificados/gravacao_bytes.pdf
python -m pdfsign validar certificados/gravacao_bytes.pdf
```

Agora o hash recalculado diverge do `messageDigest` e a aplicação informa assinatura **INVÁLIDA**. Use o arquivo assinado original como entrada para cada teste.

## Publicação e entrega

- Confiram se todos os três integrantes aparecem, apresentam sua parte e mostram o código correspondente.
- Publiquem o vídeo no YouTube com visibilidade **Não listado**. Testem o link em uma janela anônima.
- Confiram os nomes do trio no README e se o repositório público contém código, dependências, PDFs de teste e certificado público de exemplo. Mantenham os arquivos `.p12` e as senhas fora do GitHub.
- Apenas um integrante entrega a atividade. Inclua o link do vídeo e o link do repositório público.
