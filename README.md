# Windows Event Log Analyzer

Analisador de Windows Security Event Log que detecta padrões de ataque em tempo quase-real. Coleta eventos via PowerShell `Get-WinEvent`, aplica múltiplas regras de detecção (brute force, privilege escalation, lateral movement, etc.) e exporta timeline de alertas em HTML dark-theme e JSON.

---

## Funcionalidades

| Detecção | Event IDs | Lógica |
|---|---|---|
| **Brute Force** | 4625 | Janela deslizante: ≥5 falhas da mesma fonte em 15 min |
| **Account Attack** | 4625 | ≥10 falhas contra a mesma conta (qualquer source) |
| **Privilege Escalation** | 4672 + 4688 | 4672 (special privileges) seguido de processo suspeito em ≤2 min |
| **Lateral Movement** | 4624 (Type 3) | Mesma conta com logon de rede de ≥3 IPs distintos |
| **Account Creation** | 4720 | Qualquer criação de conta local |
| **Audit Log Cleared** | 1102 | Anti-forensics — limpeza de log de segurança |
| **Account Lockout** | 4740 | Lockouts com contagem e source machine |
| **Known Malware Process** | 4688 | Processos com nomes de ferramentas ofensivas conhecidas |
| **LOLBaS Abuse** | 4688 | certutil, bitsadmin, mshta etc. com args suspeitos (http, -enc, IEX) |

---

## Requisitos

- Python 3.10+
- Windows com Security Audit logging habilitado
- PowerShell 5.1+
- Execução como Administrador (acesso ao Security Event Log)

Para habilitar auditoria necessária (GPO ou Local Security Policy):
```
Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy
  - Account Logon: Audit Logon Events = Success, Failure
  - Account Management: Audit User Account Management = Success
  - Detailed Tracking: Audit Process Creation = Success  (requer CommandLine logging)
  - Logon/Logoff: Audit Special Logon = Success
```

---

## Uso

```bash
# Analisar últimas 24 horas (padrão)
python log_analyzer.py

# Analisar últimas 48 horas
python log_analyzer.py 48

# Analisar última 1 hora
python log_analyzer.py 1
```

---

## Saída Esperada

```
============================================================
  WINDOWS EVENT LOG ANALYZER v1.0 — TrustIT
  Host: DC01-PROD
  Analyzing last 24h of Security events
============================================================
[*] Analyzing brute force patterns (847 failures)...
[*] Analyzing privilege escalation (23 privilege events, 156 process events)...
[*] Analyzing lateral movement (1203 logon events)...
[*] Analyzing account creation (2 events)...
[*] Analyzing process creation events (156 events)...

[SUMMARY] 12 alerts generated
  Critical: 2
  High: 6
  Medium: 4

[+] HTML report: log_analysis_20260424_103000.html
[+] JSON report: log_analysis_20260424_103000.json
[+] Analysis complete.
```

---

## Estrutura do Alerta JSON

```json
{
  "type": "Brute Force",
  "severity": "High",
  "timestamp": "2026-04-24T09:15:33",
  "source_ip": "10.0.5.44",
  "detail": "Brute force detected: 23 failed logons from 10.0.5.44 within 15 min window",
  "event_ids": [4625],
  "count": 23
}
```

---

## Timeline HTML

O relatório HTML inclui:
- Cards com contagem por severidade
- Tabela cronológica de alertas com timestamp, tipo de ataque, detalhe, usuário/source e Event IDs correlacionados
- Hover highlight em dark theme

---

## Extensibilidade

Para adicionar novas regras, implemente uma função `detect_<nome>(events: list[dict]) -> list[dict]` e adicione ao `main()`. Cada alerta deve ter os campos: `type`, `severity`, `timestamp`, `detail`, `event_ids`.

---

*TrustIT — Lucas Santos | Analista TI N3 | Cibersegurança Windows/AD*
