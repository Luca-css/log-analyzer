# log-analyzer

Analisador do Windows Security Event Log que aplica regras de detecção de ataques e gera uma linha do tempo de alertas em HTML e JSON.

![CI](https://github.com/Luca-css/log-analyzer/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

`log_analyzer.py` coleta eventos do log *Security* do Windows via PowerShell (`Get-WinEvent`), executa um conjunto de regras de correlação sobre eles e produz alertas classificados por severidade (*Critical*, *High*, *Medium*). Ao final, grava um relatório HTML (tema escuro) e um JSON estruturado ao lado do script.

Usa apenas a biblioteca padrão do Python.

## Funcionalidades

| Regra | Event IDs | Lógica | Severidade |
|---|---|---|---|
| Brute Force | 4625 | ≥ 5 falhas da mesma origem em janela deslizante de 15 min (um alerta por origem) | High |
| Account Attack | 4625 | ≥ 10 falhas contra a mesma conta no período analisado | Medium |
| Privilege Escalation | 4672 + 4688 | Processo ofensivo ou LOLBin iniciado pelo mesmo usuário até 120 s após receber privilégios especiais | Critical / High |
| Lateral Movement | 4624 (tipo 3) | Mesma conta com logon de rede a partir de ≥ 3 origens distintas | High |
| Account Created | 4720 | Toda criação de conta | Medium |
| Audit Log Cleared | 1102 | Limpeza do log de segurança | Critical |
| Account Lockout | 4740 | Bloqueios por conta (≥ 5 bloqueios = Critical) | High / Critical |
| Known Malware Process | 4688 | Nome do executável em lista de ferramentas ofensivas (mimikatz, psexec, nc, procdump…) | Critical |
| LOLBaS Abuse | 4688 | certutil, bitsadmin, mshta, rundll32 etc. com argumentos suspeitos (`http`, `-enc`, `iex`, `downloadstring`…) | High |

Origens locais ou vazias (`-`, `::1`, `127.0.0.1`) e contas de máquina (`...$`) são ignoradas nas regras de rede.

## Como funciona

1. **Coleta** — para cada Event ID monitorado, `get_events()` executa `Get-WinEvent` (até 500 eventos por ID, nas últimas *N* horas) e converte os campos de `EventData` em dicionários via JSON.
2. **Detecção** — `run_detections()` aplica as funções `detect_*`, todas puras (recebem listas de eventos e devolvem listas de alertas).
3. **Ordenação** — alertas são ordenados por severidade e depois por horário.
4. **Relatórios** — `render_html_report()` monta a linha do tempo (com *escape* de todo conteúdo vindo dos eventos) e `generate_json_report()` exporta os mesmos alertas em JSON.

Limites como `BRUTE_FORCE_THRESHOLD`, `WINDOW_MINUTES`, `LATERAL_MOVEMENT_THRESHOLD` e as listas de processos ficam em constantes no topo do script.

## Requisitos

- Python 3.10 ou superior
- Windows com PowerShell 5.1+
- Execução como Administrador (leitura do log *Security*)
- Políticas de auditoria habilitadas para gerar os eventos:
  - *Logon/Logoff*: Audit Logon (Success, Failure) e Audit Special Logon (Success)
  - *Account Management*: Audit User Account Management (Success)
  - *Detailed Tracking*: Audit Process Creation (Success) — de preferência com linha de comando incluída no evento 4688

## Instalação e uso

```powershell
git clone https://github.com/Luca-css/log-analyzer.git
cd log-analyzer

# Últimas 24 horas (padrão)
python log_analyzer.py

# Últimas 48 horas
python log_analyzer.py 48
```

O único argumento é a janela de análise em horas; valores inválidos voltam para o padrão de 24 h. Os relatórios são salvos como `log_analysis_AAAAMMDD_HHMMSS.html` e `.json` na pasta do script.

## Exemplo de saída

```text
============================================================
  WINDOWS EVENT LOG ANALYZER v1.0 — TrustIT
  Host: DC01
  Analyzing last 24h of Security events
============================================================
[*] Analyzing brute force patterns (214 failures)...
[*] Analyzing privilege escalation (38 privilege events, 412 process events)...
[*] Analyzing lateral movement (1203 logon events)...
[*] Analyzing account creation (1 events)...
[*] Analyzing process creation events (412 events)...

[SUMMARY] 5 alerts generated
  Critical: 1
  High: 3
  Medium: 1
[+] HTML report: C:\tools\log-analyzer\log_analysis_20260424_103000.html
[+] JSON report: C:\tools\log-analyzer\log_analysis_20260424_103000.json

[+] Analysis complete.
```

Exemplo de alerta no JSON:

```json
{
  "type": "Brute Force",
  "severity": "High",
  "timestamp": "2026-04-24T09:15:33.123456-03:00",
  "source_ip": "10.0.5.44",
  "detail": "Brute force detected: 5 failed logons from 10.0.5.44 within 15 min window",
  "event_ids": [4625],
  "count": 5
}
```

## Testes

As regras são testadas com eventos sintéticos; a chamada ao PowerShell é simulada, então a suíte roda em Linux ou Windows.

```bash
pip install pytest ruff
pytest
ruff check . && ruff format --check .
```

## Estrutura do projeto

```text
log-analyzer/
├── log_analyzer.py          # coleta, regras de detecção, relatórios e CLI
├── tests/
│   └── test_log_analyzer.py
├── .github/workflows/ci.yml # lint + testes (Python 3.11 e 3.12)
├── pyproject.toml
├── LICENSE
└── README.md
```

## Aviso legal

Ferramenta de uso defensivo. Execute apenas em sistemas que você administra ou para os quais possui autorização expressa. Os alertas são heurísticos, podem gerar falsos positivos e devem ser validados por um analista.

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE).
