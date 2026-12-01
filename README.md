# Segurança de Software N3

Trabalho prático de **Segurança de Software**: aplicação de linha de comando que gera certificados
digitais X.509, assina digitalmente documentos PDF e valida assinaturas, detectando alterações.
O menu também oferece cifragem híbrida de arquivos para um destinatário.

## Integrantes

| Nome |
|------|
| Luiz Eduardo Gomes da Silva |
| Henrique Vieira Peres |
| Marcus Vinicius dos Santos Marinho |

## O que a aplicação faz

| # | Funcionalidade | Comando |
|---|----------------|---------|
| 1 | Gera par de chaves **RSA (≥ 2048 bits)** e certificado **X.509 autoassinado** (titular, validade, exportação) | `gerar-cert` |
| 2 | Assina um PDF com assinatura **real** (`adbe.pkcs7.detached`, ISO 32000), preservando o conteúdo original | `assinar` |
| 3 | Valida: encontra assinaturas, mostra o certificado, confere hash e assinatura, detecta alterações, avalia a confiança | `validar` |
| 4 | Demonstra detecção de adulteração (altera o PDF depois de assinado) | `adulterar` + `validar` |

A validação separa **três conclusões independentes**:

1. **Assinatura criptográfica** — VÁLIDA / INVÁLIDA (hash + assinatura RSA conferem?)
2. **Integridade do documento** — ÍNTEGRO / COMPROMETIDA (algo foi acrescentado ou alterado após assinar?)
3. **Confiança do certificado** — CONFIÁVEL / AUTOASSINADO / SEM CADEIA DE CONFIANÇA RECONHECIDA

Assim, uma assinatura *inválida* (documento adulterado) nunca é confundida com um certificado
*não confiável* (assinatura perfeita, mas de alguém que você ainda não declarou confiar).

## Instalação

Use **Python 3.12**.

```bash
git clone https://github.com/yRicke/seguranca-software-n3.git
cd seguranca-software-n3

python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

No Windows, a partir da raiz do repositório:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pdfsign menu
```

Dependências: [`cryptography`](https://cryptography.io) (RSA, X.509, PKCS#7/CMS) e
[`pikepdf`](https://pikepdf.readthedocs.io) (leitura da estrutura do PDF). A escrita da assinatura
no PDF (atualização incremental, `/ByteRange`, `/Contents`) e a leitura do CMS (parser ASN.1) são
implementadas neste projeto.

## Uso

Todos os comandos: `python -m pdfsign <comando> --help`. Sem argumentos, em um terminal, abre um
menu interativo (`python -m pdfsign menu`).

### 1. Gerar certificado

```bash
python -m pdfsign gerar-cert --nome "Luiz Eduardo" --org "Faculdade X" \
    --pais BR --estado GO --cidade "Rio Verde" --email luiz@exemplo.com \
    --bits 2048 --dias 365 --saida certificados
```

Gera em `certificados/`:

| Arquivo | Conteúdo | Pode publicar? |
|---------|----------|----------------|
| `luiz_eduardo.p12` | chave privada + certificado, **protegido por senha** | ❌ **NUNCA** |
| `luiz_eduardo.pem` / `.cer` | apenas o certificado público | ✅ |

A senha é pedida no terminal (não fica no histórico). Para uso não interativo: variável de
ambiente `PDFSIGN_SENHA`. Opções: `--inicio AAAA-MM-DD` (início da validade), `--ac` (gera uma
Autoridade Certificadora) e `--emissor ac.p12` (emite o certificado a partir dessa AC, formando uma cadeia).

### 2. Assinar

```bash
python -m pdfsign assinar exemplos/contrato_exemplo.pdf \
    --cert certificados/luiz_eduardo.p12 \
    --motivo "Concordo com os termos" --local "Rio Verde - GO"
# gera exemplos/contrato_exemplo_assinado.pdf
```

`--visivel` adiciona um carimbo visual (`--pagina`, `--posicao x,y,larg,alt`). O carimbo é só
decoração: a validade vem do CMS embutido, e a assinatura também existe sem ele.

### 3. Validar

```bash
python -m pdfsign validar exemplos/contrato_exemplo_assinado.pdf
python -m pdfsign validar arquivo.pdf --confiar certificados/luiz_eduardo.pem   # trata o cert como confiável
python -m pdfsign validar arquivo.pdf --json                                     # saída para scripts
```

Código de saída: `0` tudo íntegro · `1` assinatura inválida ou documento alterado · `2` sem assinaturas/erro.

Para registrar um certificado como confiável de forma permanente: `python -m pdfsign confiar certificado.pem`
(copia para `confiaveis/`, que é lida automaticamente).

### 4. Teste de integridade (adulteração)

```bash
python -m pdfsign assinar exemplos/contrato_exemplo.pdf --cert certificados/luiz_eduardo.p12

# (a) altera bytes dentro da área assinada  -> assinatura INVÁLIDA
python -m pdfsign adulterar exemplos/contrato_exemplo_assinado.pdf --modo bytes
python -m pdfsign validar   exemplos/contrato_exemplo_assinado_adulterado.pdf

# (b) anexa uma revisão ao arquivo (como um editor de PDF)  -> alteração APÓS a assinatura
python -m pdfsign adulterar exemplos/contrato_exemplo_assinado.pdf --modo incremental
python -m pdfsign validar   exemplos/contrato_exemplo_assinado_adulterado.pdf
```

Você também pode simplesmente editar o PDF assinado em qualquer editor e validar em seguida.

## Cifragem híbrida de arquivos

O destinatário cria um par RSA dedicado à cifragem e fornece a chave pública `publica.pem` ao remetente.
O remetente deve obter essa chave de uma fonte que possa verificar. A chave privada `privada.key`,
protegida por senha, fica com o destinatário.

```powershell
python -m pdfsign gerar-chaves-cifra
python -m pdfsign cifrar exemplos/contrato_exemplo.pdf --publica chaves-cifra/publica.pem -o chaves-cifra/contrato.n3
python -m pdfsign decifrar chaves-cifra/contrato.n3 --privada chaves-cifra/privada.key -o chaves-cifra/contrato_restaurado.pdf
```

Cada cifragem gera uma chave de sessão aleatória de 256 bits e um nonce. O RSA-OAEP com SHA-256
protege a chave de sessão, e o AES-256-GCM cifra e autentica os dados. O arquivo `.n3` guarda a
chave de sessão cifrada, o nonce, o conteúdo cifrado e a tag de autenticação. A restauração só grava
o destino após verificar a tag. O GCM detecta alterações no pacote, enquanto a assinatura digital do
PDF permite verificar o assinante.

A operação lê o arquivo inteiro em memória. O pacote `.n3` usa um formato próprio.
A cifragem aceita chaves RSA em PEM com pelo menos 2048 bits.

## Verificação em ferramentas externas (Adobe Acrobat Reader)

Abra `exemplos/contrato_exemplo_assinado.pdf` no Adobe Acrobat Reader e abra o painel **Assinaturas**.
A assinatura aparece com os dados do certificado. Como o certificado é **autoassinado**, o Adobe
mostra "validade desconhecida" (identidade do assinante não confiável) — comportamento esperado e
igual ao do `pdfsign`. Para o Adobe aceitar: clique com o botão direito na assinatura →
*Mostrar propriedades da assinatura* → *Mostrar certificado do assinante* → aba *Confiabilidade* →
*Adicionar aos certificados confiáveis*.

Também conferido com `pdfsig` (Poppler), `qpdf --check` e `openssl cms -verify`.

## Como funciona (resumo)

```
PDF original ──► [ bytes do PDF, exceto o espaço da assinatura ] ──► SHA-256 ──► hash (32 bytes)
                                                                       │
chave PRIVADA do assinante ──► assina(atributos assinados contendo o hash) ──► assinatura RSA
                                                                       │
               CMS/PKCS#7 = { assinatura + certificado X.509 (chave PÚBLICA) } ──► /Contents do PDF
```

* A assinatura é uma **atualização incremental**: os bytes originais ficam intactos e novos objetos
  (dicionário `/Type /Sig`, campo de assinatura, catálogo/página atualizados) são anexados ao final.
* `/ByteRange [0 a b c]` diz quais bytes são assinados: tudo, exceto o próprio valor de `/Contents`.
* **Validação:** recalcula o SHA-256 dos bytes indicados pela `/ByteRange` e compara com o
  `messageDigest` assinado; depois verifica a assinatura RSA com a chave pública do certificado.
  Bytes acrescentados depois da área assinada são analisados objeto a objeto, comparando o PDF
  até o fim da assinatura com o PDF completo.
* **Confiança:** monta a cadeia do certificado e verifica se termina em uma âncora do repositório
  de confiança (`--confiar`, pasta `confiaveis/`, ou `--sistema`).

## Estrutura do projeto

```
pdfsign/
  certs.py      geração/exportação/leitura de certificados (Funcionalidade 1)
  pdfio.py      leitura da estrutura do PDF + escrita de atualização incremental
  signer.py     assinatura do PDF (Funcionalidade 2)
  der.py        leitor ASN.1 DER/BER
  cms.py        leitura e verificação do CMS/PKCS#7
  trust.py      cadeia e confiança do certificado
  validator.py  validação e detecção de alterações (Funcionalidades 3 e 4)
  tamper.py     adulteração controlada para a demonstração
  hibrida.py    cifragem e decifragem com RSA-OAEP e AES-256-GCM
  cli.py        interface de linha de comando e menu
tests/          testes automatizados (python -m unittest discover -s tests -v)
exemplos/       PDFs de teste, certificado público de exemplo, PDFs assinados e adulterados
docs/           roteiro da apresentação
```

## Roteiro de gravação e entrega

O [roteiro do vídeo](docs/ROTEIRO_APRESENTACAO.md) contém a divisão sugerida entre os três integrantes,
os comandos da demonstração e os trechos de código a apresentar. O grupo publica o vídeo no YouTube
como **Não listado**. Um integrante envia o link do vídeo e o link deste repositório na atividade.

## Testes

```bash
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Cobrem: geração de certificado (e rejeição de chave < 2048 bits), assinatura e validação,
PDFs com xref stream e com formulário, assinatura visível, dupla assinatura, adulteração por bytes e
por revisão incremental, troca de certificado e os três níveis de confiança. Os testes de cifragem
cobrem restauração, pacote alterado, chave incorreta e proteção contra sobrescrita.

## Exemplos incluídos (`exemplos/`)

| Arquivo | Descrição |
|---------|-----------|
| `contrato_exemplo.pdf`, `relatorio_exemplo.pdf` | PDFs de teste |
| `certificado_exemplo.pem` / `.cer` | certificado **público** gerado pela aplicação (RSA 3072) |
| `contrato_exemplo_assinado.pdf` | assinado com o certificado de exemplo (assinatura visível) |
| `contrato_exemplo_adulterado_bytes.pdf` | adulterado por bytes → assinatura inválida |
| `contrato_exemplo_adulterado_incremental.pdf` | adulterado por nova revisão → alteração detectada |

A chave privada do certificado de exemplo **não** foi publicada; gere o seu com `gerar-cert`.

## Limitações conhecidas

* Cadeia de confiança local: não usa ICP-Brasil nem consulta revogação (LCR/OCSP).
* Sem carimbo do tempo (TSA): o horário da assinatura é declarado pelo assinante.
* Perfil `adbe.pkcs7.detached` (suficiente para Adobe e demais leitores), não PAdES-LTV.
* Não suporta PDFs criptografados. Assinaturas RSA; a leitura aceita também ECDSA/RSA-PSS.


## Projetos de origem

- [Assinatura Digital PDF](https://github.com/yRicke/assinatura-digital-pdf) forneceu o fluxo de certificados, assinatura, validação e exemplos.
- [Criptografia Híbrida com OpenSSL](https://github.com/yRicke/criptografia-hibrida-openssl) forneceu o fluxo de cifragem e decifragem com RSA-OAEP e AES. A implementação integrada usa a biblioteca Python `cryptography` e o modo GCM.
