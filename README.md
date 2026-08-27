# SOC IOC Triage Automator

O **SOC IOC Triage Automator** é uma ferramenta em Python para otimização do **MTTR (Mean Time to Resolve)** na triagem inicial e enriquecimento de Indicadores de Comprometimento (IoCs) — IP, domínio, URL ou e-mail — dentro de um Centro de Operações de Segurança (SOC).

A ferramenta automatiza o processo de análise de reputação, consulta de infraestrutura externa, cálculo de risco e preservação de evidências.

## 🚀 Fluxo de Execução da Ferramenta

O fluxo visual abaixo demonstra a sequência automatizada que ocorre a cada análise:

```text
  [Entrada do Analista] (URL, Domínio, IP ou E-mail)
           ↓
  [IOC Extraction & Validation] ➔ Isola e classifica o tipo de artefato
           ↓
  [WHOIS Infrastructure Query] ➔ Calcula a idade do domínio em dias
           ↓
  [VirusTotal Threat Intel] ➔ Coleta o Detection Ratio & Confidence
           ↓
  [Risk Score & MITRE Mapping] ➔ Aplica a lógica SOC e associa táticas potenciais
           ↓
  [Report & JSON Generation] ➔ Armazena as evidências de forma estruturada
```

A lógica de triagem vive em [`ioc_core.py`](ioc_core.py) e é reaproveitada por duas interfaces:

- [`analyzer.py`](analyzer.py) — CLI em terminal (Rich)
- [`gui_app.py`](gui_app.py) — app desktop nativo (PySide6/Qt)

### App desktop

Tema dark estilo cyber-sec. Digite um IoC e clique **ANALISAR** para ver, num painel só: veredicto de risco colorido (HIGH/MEDIUM/LOW), dados de WHOIS, reputação no VirusTotal, hipóteses de associação ao MITRE ATT&CK quando aplicável, e o IoC já desarmado com botão de copiar. O histórico de análises fica na barra lateral (carregado a partir dos relatórios salvos em `reports/`) e permite reabrir qualquer resultado anterior com um clique.

### Recon (bug bounty / pentest)

O botão **RECON** (no app desktop) mapeia a superfície de ataque de um domínio: enumera subdomínios via Certificate Transparency ([crt.sh](https://crt.sh), passivo) combinado com brute-force DNS usando a wordlist [SecLists subdomains-top1million-5000](https://github.com/danielmiessler/SecLists) (MIT license, em [`wordlists/`](wordlists/)), resolve cada um para IP, varre um conjunto de ~24 portas comuns via TCP connect scan, e categoriza cada subdomínio por severidade (nome sugerindo superfície sensível como `admin`/`dev`/`api`, ou portas de risco como bancos de dados, RDP, VNC expostos). Os resultados vão para `reports/recon_<domínio>_<timestamp>.json`.

**A varredura de portas envolve conexões TCP diretas no alvo — use apenas em domínios que você tem autorização explícita para testar** (escopo de um programa de bug bounty ou contrato de pentest assinado). O app pede confirmação antes de cada scan.

## Configuração

```bash
pip install -r requirements.txt
cp .env.example .env
```

> **Windows:** se o comando `python`/`pip` não for encontrado ou apontar para um interpretador sem os pacotes instalados, use o launcher `py` no lugar (`py -m pip install -r requirements.txt`, `py analyzer.py`, `py gui_app.py`).

Preencha o `.env` com sua chave da API do [VirusTotal](https://www.virustotal.com/gui/my-apikey):

```
VT_API_KEY=sua_chave_aqui
```

## Uso

```bash
py analyzer.py   # CLI em terminal
py gui_app.py    # app desktop
```

## Estrutura do projeto

```
ioc_core.py     # lógica de triagem (validação, defang, WHOIS, VirusTotal, relatórios)
recon_core.py   # lógica de recon (crt.sh, brute-force DNS, varredura de portas)
analyzer.py     # interface CLI
gui_app.py      # interface desktop
wordlists/      # wordlist de subdomínios usada pelo Recon
reports/        # evidências e relatórios gerados (não versionado)
```
