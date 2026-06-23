# SOC IOC Triage Automator

O **SOC IOC Triage Automator** é uma ferramenta interativa em linha de comando (CLI) desenvolvida em Python para otimização do **MTTR (Mean Time to Resolve)** na triagem inicial e enriquecimento de Indicadores de Comprometimento (IoCs) dentro de um Centro de Operações de Segurança (SOC). 

A ferramenta automatiza o processo de análise de reputação, consulta de infraestrutura externa, cálculo de risco e preservação de evidências.

## 🚀 Fluxo de Execução da Ferramenta

O fluxo visual abaixo demonstra a sequência automatizada que ocorre no terminal a cada análise:

```text
  [Entrada do Analista] (URL, Domínio ou IP)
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
