"""
log_analyzer.py
Windows Event Log Analyzer — Attack Pattern Detection
Author: Lucas Santos | TrustIT
Version: 1.0.0
"""

from __future__ import annotations

import datetime
import html
import json
import socket
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

# ─── CONSTANTS ────────────────────────────────────────────────────────────────

# Event IDs monitored
EID_LOGON_FAILURE = 4625  # Failed logon
EID_SPECIAL_LOGON = 4672  # Special privileges assigned (admin)
EID_PROCESS_CREATE = 4688  # New process created
EID_ACCOUNT_CREATED = 4720  # User account created
EID_LOGON_SUCCESS = 4624  # Successful logon
EID_ACCOUNT_LOCKED = 4740  # User account locked out
EID_PASS_CHANGED = 4723  # Password change attempt
EID_PASS_RESET = 4724  # Password reset
EID_GROUP_CHANGED = 4732  # Member added to security group
EID_AUDIT_CLEARED = 1102  # Security audit log was cleared
EID_SCHED_TASK = 4698  # Scheduled task created

BRUTE_FORCE_THRESHOLD = 5  # failures per source within window
LATERAL_MOVEMENT_THRESHOLD = 3  # unique source IPs for same account
WINDOW_MINUTES = 15
PRIV_ESC_WINDOW_SECONDS = 120  # 4688 must follow 4672 within this window
LOCKOUT_CRITICAL_THRESHOLD = 5
DEFAULT_HOURS_BACK = 24

IGNORED_SOURCES = ("", "-", "UNKNOWN", "::1", "127.0.0.1")

SUSPICIOUS_PROCESSES = {
    "mimikatz.exe",
    "meterpreter.exe",
    "nc.exe",
    "ncat.exe",
    "psexec.exe",
    "wce.exe",
    "fgdump.exe",
    "gsecdump.exe",
    "pwdump.exe",
    "procdump.exe",
    "wmiexec.exe",
    "smbexec.exe",
}

LOLBAS_PROCESSES = {
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "installutil.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regasm.exe",
    "regsvcs.exe",
}

SUSPICIOUS_CMDLINE_KEYWORDS = [
    "http",
    "ftp",
    "encodedcommand",
    "-enc",
    "frombase64",
    "iex",
    "downloadstring",
    "bypass",
    "hidden",
    "noprofile",
    "invoke-expression",
]

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


# ─── POWERSHELL EVENT COLLECTION ─────────────────────────────────────────────


def build_ps_command(event_id: int, start_time: str, max_events: int = 500) -> str:
    """Build the PowerShell script that exports Security events as JSON."""
    return f"""
$start = [datetime]::Parse('{start_time}')
$filter = @{{
    LogName   = 'Security'
    Id        = {event_id}
    StartTime = $start
}}
try {{
    $events = Get-WinEvent -FilterHashtable $filter -MaxEvents {max_events} -ErrorAction Stop
    $result = $events | ForEach-Object {{
        $xml = [xml]$_.ToXml()
        $data = @{{
            TimeCreated = $_.TimeCreated.ToString('o'); EventId = $_.Id; Message = $_.Message
        }}
        foreach ($d in $xml.Event.EventData.Data) {{
            if ($d.Name) {{ $data[$d.Name] = $d.'#text' }}
        }}
        $data
    }}
    $result | ConvertTo-Json -Depth 3
}} catch {{
    Write-Output '[]'
}}
"""


def parse_ps_json(raw: str) -> list[dict]:
    """Parse PowerShell ConvertTo-Json output into a list of event dicts."""
    raw = raw.strip()
    if not raw or raw == "[]":
        return []
    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        return [parsed]
    return parsed if isinstance(parsed, list) else []


def get_events(event_id: int, max_events: int = 500, hours_back: int = 24) -> list[dict]:
    """Retrieve Windows Event Log entries via PowerShell Get-WinEvent."""
    start = datetime.datetime.now() - datetime.timedelta(hours=hours_back)
    ps_cmd = build_ps_command(event_id, start.strftime("%Y-%m-%dT%H:%M:%S"), max_events)
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=90,
        )
        return parse_ps_json(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return []


def parse_datetime(dt_str: str) -> datetime.datetime | None:
    """Parse ISO datetime string to datetime object."""
    if not dt_str:
        return None
    try:
        return datetime.datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
    except ValueError:
        try:
            return datetime.datetime.strptime(dt_str[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None


# ─── DETECTION RULES ─────────────────────────────────────────────────────────


def detect_brute_force(events_4625: list[dict]) -> list[dict]:
    """Detect brute force: many failed logons from same source IP or for same account."""
    alerts = []
    print(f"[*] Analyzing brute force patterns ({len(events_4625)} failures)...")

    # Group by source IP + time window
    ip_attempts: dict[str, list[datetime.datetime]] = defaultdict(list)
    user_attempts: dict[str, list[datetime.datetime]] = defaultdict(list)

    for ev in events_4625:
        ts = parse_datetime(ev.get("TimeCreated", ""))
        src_ip = ev.get("IpAddress", ev.get("WorkstationName", "UNKNOWN"))
        target_user = ev.get("TargetUserName", "UNKNOWN")

        if ts:
            ip_attempts[src_ip].append(ts)
            user_attempts[target_user].append(ts)

    # Sliding window check per source IP
    for src_ip, timestamps in ip_attempts.items():
        if src_ip in IGNORED_SOURCES:
            continue
        timestamps.sort()
        window_start = 0
        for i, ts in enumerate(timestamps):
            # Remove events outside window
            while (ts - timestamps[window_start]).total_seconds() > WINDOW_MINUTES * 60:
                window_start += 1
            count_in_window = i - window_start + 1
            if count_in_window >= BRUTE_FORCE_THRESHOLD:
                alerts.append(
                    {
                        "type": "Brute Force",
                        "severity": "High",
                        "timestamp": ts.isoformat(),
                        "source_ip": src_ip,
                        "detail": (
                            f"Brute force detected: {count_in_window} failed logons "
                            f"from {src_ip} within {WINDOW_MINUTES} min window"
                        ),
                        "event_ids": [4625],
                        "count": count_in_window,
                    }
                )
                break  # one alert per source

    # Check per target user
    for user, timestamps in user_attempts.items():
        if user in ("", "-", "UNKNOWN"):
            continue
        if len(timestamps) >= BRUTE_FORCE_THRESHOLD * 2:
            alerts.append(
                {
                    "type": "Account Attack",
                    "severity": "Medium",
                    "timestamp": max(timestamps).isoformat(),
                    "target_user": user,
                    "detail": f"Account '{user}' targeted: {len(timestamps)} failed logon attempts",
                    "event_ids": [4625],
                    "count": len(timestamps),
                }
            )

    return alerts


def detect_privilege_escalation(events_4672: list[dict], events_4688: list[dict]) -> list[dict]:
    """Detect privilege escalation: 4672 followed by a suspicious 4688 within a short window.

    Only processes in SUSPICIOUS_PROCESSES (Critical) or LOLBAS_PROCESSES (High)
    launched by the same user up to PRIV_ESC_WINDOW_SECONDS after the 4672 are flagged.
    """
    alerts = []
    print(
        f"[*] Analyzing privilege escalation ({len(events_4672)} privilege events, "
        f"{len(events_4688)} process events)..."
    )

    priv_sessions: dict[str, list[datetime.datetime]] = defaultdict(list)
    for ev in events_4672:
        user = ev.get("SubjectUserName", ev.get("TargetUserName", ""))
        ts = parse_datetime(ev.get("TimeCreated", ""))
        if user and ts:
            priv_sessions[user.lower()].append(ts)

    for ev in events_4688:
        proc_name = (ev.get("NewProcessName") or ev.get("ProcessName") or "").lower()
        user = ev.get("SubjectUserName", "").lower()
        ts = parse_datetime(ev.get("TimeCreated", ""))

        if not ts or not user:
            continue

        exe = Path(proc_name.replace("\\", "/")).name
        suspicious = exe in SUSPICIOUS_PROCESSES or exe in LOLBAS_PROCESSES
        if not suspicious:
            continue

        for priv_ts in priv_sessions.get(user, []):
            delta = (ts - priv_ts).total_seconds()
            if 0 <= delta <= PRIV_ESC_WINDOW_SECONDS:
                severity = "Critical" if exe in SUSPICIOUS_PROCESSES else "High"
                alerts.append(
                    {
                        "type": "Privilege Escalation",
                        "severity": severity,
                        "timestamp": ts.isoformat(),
                        "target_user": user,
                        "detail": (
                            f"User '{user}' received elevated privileges (4672) "
                            f"then launched '{exe}' within {int(delta)}s"
                        ),
                        "event_ids": [4672, 4688],
                        "process": proc_name,
                    }
                )
                break

    return alerts


def detect_lateral_movement(events_4624: list[dict]) -> list[dict]:
    """Detect lateral movement: same account logging in from multiple IPs (Type 3 = network)."""
    alerts = []
    print(f"[*] Analyzing lateral movement ({len(events_4624)} logon events)...")

    # Logon type 3 = Network (SMB, RPC, WMI, etc.)
    type3_logins: dict[str, set] = defaultdict(set)  # user -> set of source IPs
    type3_times: dict[str, list] = defaultdict(list)

    for ev in events_4624:
        logon_type = str(ev.get("LogonType", "0"))
        if logon_type != "3":
            continue
        user = ev.get("TargetUserName", "")
        src_ip = ev.get("IpAddress", ev.get("WorkstationName", ""))
        ts = parse_datetime(ev.get("TimeCreated", ""))

        if not user or user.endswith("$") or src_ip in IGNORED_SOURCES:
            continue

        type3_logins[user].add(src_ip)
        if ts:
            type3_times[user].append(ts)

    for user, src_ips in type3_logins.items():
        if len(src_ips) >= LATERAL_MOVEMENT_THRESHOLD:
            times = type3_times.get(user, [])
            ts_str = max(times).isoformat() if times else ""
            sources = sorted(src_ips)
            alerts.append(
                {
                    "type": "Lateral Movement",
                    "severity": "High",
                    "timestamp": ts_str,
                    "target_user": user,
                    "detail": (
                        f"User '{user}' authenticated via network (Type 3) from "
                        f"{len(src_ips)} different sources: {', '.join(sources[:5])}"
                    ),
                    "event_ids": [4624],
                    "source_count": len(src_ips),
                    "sources": sources,
                }
            )

    return alerts


def detect_account_creation(events_4720: list[dict]) -> list[dict]:
    """Flag new user account creation events."""
    alerts = []
    print(f"[*] Analyzing account creation ({len(events_4720)} events)...")
    for ev in events_4720:
        new_user = ev.get("TargetUserName", "UNKNOWN")
        creator = ev.get("SubjectUserName", "UNKNOWN")
        alerts.append(
            {
                "type": "Account Created",
                "severity": "Medium",
                "timestamp": ev.get("TimeCreated", ""),
                "target_user": new_user,
                "detail": f"New local account '{new_user}' created by '{creator}'",
                "event_ids": [4720],
            }
        )
    return alerts


def detect_audit_log_cleared(events_1102: list[dict]) -> list[dict]:
    """Flag security audit log cleared — common attacker anti-forensics."""
    alerts = []
    for ev in events_1102:
        user = ev.get("SubjectUserName", "UNKNOWN")
        alerts.append(
            {
                "type": "Audit Log Cleared",
                "severity": "Critical",
                "timestamp": ev.get("TimeCreated", ""),
                "target_user": user,
                "detail": (
                    f"Security audit log cleared by '{user}' — "
                    "possible anti-forensics/covering tracks"
                ),
                "event_ids": [1102],
            }
        )
    return alerts


def detect_account_lockouts(events_4740: list[dict]) -> list[dict]:
    """Flag account lockouts — may indicate brute force or automated attack."""
    alerts = []
    lockout_counts: Counter = Counter()
    lockout_details = {}
    for ev in events_4740:
        user = ev.get("TargetUserName", "UNKNOWN")
        caller = ev.get("TargetDomainName", ev.get("SubjectUserName", "UNKNOWN"))
        lockout_counts[user] += 1
        lockout_details[user] = {"caller": caller, "ts": ev.get("TimeCreated", "")}

    for user, count in lockout_counts.items():
        info = lockout_details[user]
        severity = "Critical" if count >= LOCKOUT_CRITICAL_THRESHOLD else "High"
        alerts.append(
            {
                "type": "Account Lockout",
                "severity": severity,
                "timestamp": info["ts"],
                "target_user": user,
                "detail": (
                    f"Account '{user}' locked out {count} time(s). Caller machine: {info['caller']}"
                ),
                "event_ids": [4740],
                "count": count,
            }
        )
    return alerts


def has_suspicious_cmdline(cmdline: str) -> bool:
    """Return True if the command line contains a download/obfuscation keyword."""
    lowered = str(cmdline).lower()
    return any(kw in lowered for kw in SUSPICIOUS_CMDLINE_KEYWORDS)


def detect_suspicious_processes_in_events(events_4688: list[dict]) -> list[dict]:
    """Flag known-bad or LOLBaS process launches from event logs."""
    alerts = []
    print(f"[*] Analyzing process creation events ({len(events_4688)} events)...")
    for ev in events_4688:
        proc_path = ev.get("NewProcessName") or ev.get("ProcessName") or ""
        proc_name = Path(proc_path.replace("\\", "/")).name.lower()
        parent = (ev.get("ParentProcessName") or "").lower()
        parent_name = Path(parent.replace("\\", "/")).name
        user = ev.get("SubjectUserName", "UNKNOWN")
        ts = ev.get("TimeCreated", "")
        cmdline = ev.get("CommandLine", ev.get("ProcessCommandLine", ""))

        if proc_name in SUSPICIOUS_PROCESSES:
            alerts.append(
                {
                    "type": "Known Malware Process",
                    "severity": "Critical",
                    "timestamp": ts,
                    "target_user": user,
                    "detail": (
                        f"Known malware '{proc_name}' executed by '{user}' "
                        f"(parent: {parent_name}). CMD: {str(cmdline)[:100]}"
                    ),
                    "event_ids": [4688],
                    "process": proc_path,
                }
            )
        elif proc_name in LOLBAS_PROCESSES and has_suspicious_cmdline(cmdline):
            alerts.append(
                {
                    "type": "LOLBaS Abuse",
                    "severity": "High",
                    "timestamp": ts,
                    "target_user": user,
                    "detail": (
                        f"LOLBaS '{proc_name}' with suspicious args by '{user}': "
                        f"{str(cmdline)[:120]}"
                    ),
                    "event_ids": [4688],
                    "process": proc_path,
                }
            )
    return alerts


def run_detections(events: dict[int, list[dict]]) -> list[dict]:
    """Run every detection rule over events keyed by Event ID and return sorted alerts."""

    def ev(eid: int) -> list[dict]:
        return events.get(eid, [])

    all_alerts: list[dict] = []
    all_alerts.extend(detect_brute_force(ev(EID_LOGON_FAILURE)))
    all_alerts.extend(detect_privilege_escalation(ev(EID_SPECIAL_LOGON), ev(EID_PROCESS_CREATE)))
    all_alerts.extend(detect_lateral_movement(ev(EID_LOGON_SUCCESS)))
    all_alerts.extend(detect_account_creation(ev(EID_ACCOUNT_CREATED)))
    all_alerts.extend(detect_audit_log_cleared(ev(EID_AUDIT_CLEARED)))
    all_alerts.extend(detect_account_lockouts(ev(EID_ACCOUNT_LOCKED)))
    all_alerts.extend(detect_suspicious_processes_in_events(ev(EID_PROCESS_CREATE)))
    return sort_alerts(all_alerts)


def sort_alerts(alerts: list[dict]) -> list[dict]:
    """Sort by severity (Critical first), then timestamp."""
    return sorted(
        alerts,
        key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "Info"), 4), x.get("timestamp", "")),
    )


def severity_counts(alerts: list[dict]) -> Counter:
    return Counter(a.get("severity") for a in alerts)


# ─── REPORT GENERATION ────────────────────────────────────────────────────────


def severity_color(sev: str) -> str:
    return {
        "Critical": "#ff4444",
        "High": "#ff8800",
        "Medium": "#ffdd00",
        "Low": "#00d4ff",
        "Info": "#aaaaaa",
    }.get(sev, "#fff")


REPORT_CSS = """
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:#020c1b; color:#ccd6f6; font-family:'Segoe UI',monospace; padding:30px; }
  h1 { color:#00d4ff; font-size:26px; letter-spacing:2px; margin-bottom:4px; }
  .sub { color:#8892b0; font-size:13px; margin-bottom:24px; }
  .cards { display:flex; gap:20px; flex-wrap:wrap; margin-bottom:28px; }
  .card { background:#0a192f; border:1px solid #1e3a5f; border-radius:8px; padding:14px 22px; }
  .card .lbl { color:#8892b0; font-size:11px; text-transform:uppercase; letter-spacing:1px; }
  .card .val { font-size:22px; font-weight:bold; margin-top:4px; }
  table { width:100%; border-collapse:collapse; }
  th { background:#0a192f; color:#00d4ff; padding:10px; font-size:11px; text-transform:uppercase;
       letter-spacing:1px; border-bottom:2px solid #1e3a5f; text-align:left; }
  td { padding:9px 10px; border-bottom:1px solid #0d2137; vertical-align:top; }
  tr:hover td { background:#0d2137; }
  .section { color:#00d4ff; font-size:15px; margin:28px 0 10px; border-bottom:1px solid #1e3a5f;
             padding-bottom:6px; text-transform:uppercase; letter-spacing:2px; }
  .empty { color:#00ff88; text-align:center; padding:30px; font-size:16px; }
  .badge { color:#000; padding:2px 8px; border-radius:4px; font-weight:bold; font-size:11px; }
  footer { margin-top:36px; color:#4a5568; font-size:12px; text-align:center;
           border-top:1px solid #1e3a5f; padding-top:14px; }
"""


def render_html_report(all_alerts: list[dict], hostname: str, timestamp: str) -> str:
    """Render the alert timeline as a standalone HTML page (all fields HTML-escaped)."""
    esc = html.escape
    counts = severity_counts(all_alerts)
    total = len(all_alerts)

    timeline_rows = ""
    for a in all_alerts:
        sc = severity_color(a["severity"])
        ts = a.get("timestamp", "")[:19].replace("T", " ")
        eids = ", ".join(str(e) for e in a.get("event_ids", []))
        who = a.get("target_user", a.get("source_ip", ""))
        timeline_rows += f"""
        <tr>
          <td style="color:#8892b0;font-size:12px;white-space:nowrap">{esc(ts)}</td>
          <td><span class="badge" style="background:{sc}">{esc(a["severity"])}</span></td>
          <td style="color:#00d4ff;font-size:13px">{esc(a["type"])}</td>
          <td style="color:#e0e0e0;font-size:12px">{esc(a["detail"])}</td>
          <td style="color:#8892b0;font-size:11px">{esc(str(who))}</td>
          <td style="color:#4a5568;font-size:11px">{eids}</td>
        </tr>"""

    if all_alerts:
        body = (
            "<table><thead><tr><th>Timestamp</th><th>Severity</th><th>Attack Type</th>"
            "<th>Detail</th><th>User/Source</th><th>Event IDs</th></tr></thead><tbody>"
            + timeline_rows
            + "</tbody></table>"
        )
    else:
        body = '<div class="empty">No attack patterns detected.</div>'

    host = esc(hostname)
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Event Log Analysis — {host}</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<h1>WINDOWS EVENT LOG ANALYZER</h1>
<div class="sub">Attack Pattern Detection Report — {host} — {timestamp}</div>
<div class="cards">
  <div class="card"><div class="lbl">Total Alerts</div>
    <div class="val" style="color:#00d4ff">{total}</div></div>
  <div class="card"><div class="lbl">Critical</div>
    <div class="val" style="color:#ff4444">{counts["Critical"]}</div></div>
  <div class="card"><div class="lbl">High</div>
    <div class="val" style="color:#ff8800">{counts["High"]}</div></div>
  <div class="card"><div class="lbl">Medium</div>
    <div class="val" style="color:#ffdd00">{counts["Medium"]}</div></div>
</div>
<div class="section">Attack Timeline</div>
{body}
<footer>TrustIT — Log Analyzer v1.0 | {timestamp}</footer>
</body>
</html>"""


def generate_html_report(all_alerts: list[dict], output_path: str) -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    content = render_html_report(all_alerts, socket.gethostname(), timestamp)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"[+] HTML report: {output_path}")


def build_json_report(all_alerts: list[dict], hostname: str, generated: str) -> dict:
    return {
        "generated": generated,
        "hostname": hostname,
        "total_alerts": len(all_alerts),
        "alerts": all_alerts,
    }


def generate_json_report(all_alerts: list[dict], output_path: str) -> None:
    report = build_json_report(
        all_alerts, socket.gethostname(), datetime.datetime.now().isoformat()
    )
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"[+] JSON report: {output_path}")


# ─── MAIN ─────────────────────────────────────────────────────────────────────


def parse_hours_arg(argv: list[str]) -> int:
    """Return the look-back window in hours from argv[1]; default 24 on missing/invalid."""
    if len(argv) > 1:
        try:
            return int(argv[1])
        except ValueError:
            pass
    return DEFAULT_HOURS_BACK


def main(argv: list[str] | None = None) -> int:
    hours_back = parse_hours_arg(sys.argv if argv is None else argv)

    print("=" * 60)
    print("  WINDOWS EVENT LOG ANALYZER v1.0 — TrustIT")
    print(f"  Host: {socket.gethostname()}")
    print(f"  Analyzing last {hours_back}h of Security events")
    print("=" * 60)

    # Collect events
    event_ids = (
        EID_LOGON_FAILURE,
        EID_SPECIAL_LOGON,
        EID_PROCESS_CREATE,
        EID_ACCOUNT_CREATED,
        EID_LOGON_SUCCESS,
        EID_ACCOUNT_LOCKED,
        EID_AUDIT_CLEARED,
    )
    events = {eid: get_events(eid, hours_back=hours_back) for eid in event_ids}

    # Run detections (sorted by severity, then timestamp)
    all_alerts = run_detections(events)

    print(f"\n[SUMMARY] {len(all_alerts)} alerts generated")
    counts = severity_counts(all_alerts)
    for s in ("Critical", "High", "Medium", "Low"):
        if counts[s]:
            print(f"  {s}: {counts[s]}")

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    script_dir = Path(__file__).parent
    generate_html_report(all_alerts, str(script_dir / f"log_analysis_{ts}.html"))
    generate_json_report(all_alerts, str(script_dir / f"log_analysis_{ts}.json"))

    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
