"""
log_analyzer.py
Windows Event Log Analyzer — Attack Pattern Detection
Author: Lucas Santos | TrustIT
Version: 1.0.0
"""

import subprocess
import json
import datetime
import sys
import socket
import re
from collections import Counter, defaultdict
from pathlib import Path


# ─── CONSTANTS ────────────────────────────────────────────────────────────────

# Event IDs monitored
EID_LOGON_FAILURE   = 4625   # Failed logon
EID_SPECIAL_LOGON   = 4672   # Special privileges assigned (admin)
EID_PROCESS_CREATE  = 4688   # New process created
EID_ACCOUNT_CREATED = 4720   # User account created
EID_LOGON_SUCCESS   = 4624   # Successful logon
EID_ACCOUNT_LOCKED  = 4740   # User account locked out
EID_PASS_CHANGED    = 4723   # Password change attempt
EID_PASS_RESET      = 4724   # Password reset
EID_GROUP_CHANGED   = 4732   # Member added to security group
EID_AUDIT_CLEARED   = 1102   # Security audit log was cleared
EID_SCHED_TASK      = 4698   # Scheduled task created

BRUTE_FORCE_THRESHOLD   = 5    # failures per source within window
LATERAL_MOVEMENT_THRESHOLD = 3  # unique source IPs for same account
WINDOW_MINUTES = 15

SUSPICIOUS_PROCESSES = {
    "mimikatz.exe", "meterpreter.exe", "nc.exe", "ncat.exe", "psexec.exe",
    "wce.exe", "fgdump.exe", "gsecdump.exe", "pwdump.exe",
    "procdump.exe", "wmiexec.exe", "smbexec.exe",
}

LOLBAS_PROCESSES = {
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
    "wscript.exe", "cscript.exe", "installutil.exe", "msiexec.exe",
    "rundll32.exe", "regasm.exe", "regsvcs.exe",
}


# ─── POWERSHELL EVENT COLLECTION ─────────────────────────────────────────────

def get_events(event_id: int, max_events: int = 500, hours_back: int = 24) -> list[dict]:
    """Retrieve Windows Event Log entries via PowerShell Get-WinEvent."""
    start_time = (datetime.datetime.now() - datetime.timedelta(hours=hours_back)).strftime("%Y-%m-%dT%H:%M:%S")

    ps_cmd = f"""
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
        $data = @{{ TimeCreated = $_.TimeCreated.ToString('o'); EventId = $_.Id; Message = $_.Message }}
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
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=90
        )
        raw = result.stdout.strip()
        if not raw or raw == "[]":
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return [parsed]
        return parsed if isinstance(parsed, list) else []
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
        if src_ip in ("", "-", "UNKNOWN", "::1", "127.0.0.1"):
            continue
        timestamps.sort()
        window_start = 0
        for i, ts in enumerate(timestamps):
            # Remove events outside window
            while (ts - timestamps[window_start]).total_seconds() > WINDOW_MINUTES * 60:
                window_start += 1
            count_in_window = i - window_start + 1
            if count_in_window >= BRUTE_FORCE_THRESHOLD:
                alerts.append({
                    "type": "Brute Force",
                    "severity": "High",
                    "timestamp": ts.isoformat(),
                    "source_ip": src_ip,
                    "detail": f"Brute force detected: {count_in_window} failed logons from {src_ip} within {WINDOW_MINUTES} min window",
                    "event_ids": [4625],
                    "count": count_in_window,
                })
                break  # one alert per source

    # Check per target user
    for user, timestamps in user_attempts.items():
        if user in ("", "-", "UNKNOWN"):
            continue
        if len(timestamps) >= BRUTE_FORCE_THRESHOLD * 2:
            alerts.append({
                "type": "Account Attack",
                "severity": "Medium",
                "timestamp": max(timestamps).isoformat(),
                "target_user": user,
                "detail": f"Account '{user}' targeted: {len(timestamps)} failed logon attempts",
                "event_ids": [4625],
                "count": len(timestamps),
            })

    return alerts


def detect_privilege_escalation(events_4672: list[dict], events_4688: list[dict]) -> list[dict]:
    """Detect privilege escalation: 4672 followed by suspicious 4688 within short window."""
    alerts = []
    print(f"[*] Analyzing privilege escalation ({len(events_4672)} privilege events, {len(events_4688)} process events)...")

    # Index 4688 events by subject/time
    priv_sessions: dict[str, list[datetime.datetime]] = defaultdict(list)
    for ev in events_4672:
        user = ev.get("SubjectUserName", ev.get("TargetUserName", ""))
        ts = parse_datetime(ev.get("TimeCreated", ""))
        if user and ts:
            priv_sessions[user.lower()].append(ts)

    # For each 4688 after a 4672 for the same user within 2 minutes
    for ev in events_4688:
        proc_name = (ev.get("NewProcessName") or ev.get("ProcessName") or "").lower()
        user = ev.get("SubjectUserName", "").lower()
        ts = parse_datetime(ev.get("TimeCreated", ""))

        if not ts or not user:
            continue

        suspicious = Path(proc_name).name in SUSPICIOUS_PROCESSES or Path(proc_name).name in LOLBAS_PROCESSES

        if user in priv_sessions:
            for priv_ts in priv_sessions[user]:
                delta = (ts - priv_ts).total_seconds()
                if 0 <= delta <= 120:  # within 2 minutes after privilege grant
                    severity = "Critical" if Path(proc_name).name in SUSPICIOUS_PROCESSES else "High"
                    alerts.append({
                        "type": "Privilege Escalation",
                        "severity": severity,
                        "timestamp": ts.isoformat(),
                        "target_user": user,
                        "detail": f"User '{user}' received elevated privileges (4672) then launched '{Path(proc_name).name}' within {int(delta)}s",
                        "event_ids": [4672, 4688],
                        "process": proc_name,
                    })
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

        if not user or user.endswith("$") or src_ip in ("", "-", "::1", "127.0.0.1", "UNKNOWN"):
            continue

        type3_logins[user].add(src_ip)
        if ts:
            type3_times[user].append(ts)

    for user, src_ips in type3_logins.items():
        if len(src_ips) >= LATERAL_MOVEMENT_THRESHOLD:
            times = type3_times.get(user, [])
            ts_str = max(times).isoformat() if times else ""
            alerts.append({
                "type": "Lateral Movement",
                "severity": "High",
                "timestamp": ts_str,
                "target_user": user,
                "detail": f"User '{user}' authenticated via network (Type 3) from {len(src_ips)} different sources: {', '.join(list(src_ips)[:5])}",
                "event_ids": [4624],
                "source_count": len(src_ips),
                "sources": list(src_ips),
            })

    return alerts


def detect_account_creation(events_4720: list[dict]) -> list[dict]:
    """Flag new user account creation events."""
    alerts = []
    print(f"[*] Analyzing account creation ({len(events_4720)} events)...")
    for ev in events_4720:
        new_user = ev.get("TargetUserName", "UNKNOWN")
        creator = ev.get("SubjectUserName", "UNKNOWN")
        ts = ev.get("TimeCreated", "")
        alerts.append({
            "type": "Account Created",
            "severity": "Medium",
            "timestamp": ts,
            "target_user": new_user,
            "detail": f"New local account '{new_user}' created by '{creator}'",
            "event_ids": [4720],
        })
    return alerts


def detect_audit_log_cleared(events_1102: list[dict]) -> list[dict]:
    """Flag security audit log cleared — common attacker anti-forensics."""
    alerts = []
    for ev in events_1102:
        user = ev.get("SubjectUserName", "UNKNOWN")
        ts = ev.get("TimeCreated", "")
        alerts.append({
            "type": "Audit Log Cleared",
            "severity": "Critical",
            "timestamp": ts,
            "target_user": user,
            "detail": f"Security audit log cleared by '{user}' — possible anti-forensics/covering tracks",
            "event_ids": [1102],
        })
    return alerts


def detect_account_lockouts(events_4740: list[dict]) -> list[dict]:
    """Flag account lockouts — may indicate brute force or automated attack."""
    alerts = []
    lockout_counts: Counter = Counter()
    lockout_details = {}
    for ev in events_4740:
        user = ev.get("TargetUserName", "UNKNOWN")
        caller = ev.get("TargetDomainName", ev.get("SubjectUserName", "UNKNOWN"))
        ts = ev.get("TimeCreated", "")
        lockout_counts[user] += 1
        lockout_details[user] = {"caller": caller, "ts": ts}

    for user, count in lockout_counts.items():
        info = lockout_details[user]
        severity = "Critical" if count >= 5 else "High"
        alerts.append({
            "type": "Account Lockout",
            "severity": severity,
            "timestamp": info["ts"],
            "target_user": user,
            "detail": f"Account '{user}' locked out {count} time(s). Caller machine: {info['caller']}",
            "event_ids": [4740],
            "count": count,
        })
    return alerts


def detect_suspicious_processes_in_events(events_4688: list[dict]) -> list[dict]:
    """Flag known-bad or LOLBaS process launches from event logs."""
    alerts = []
    print(f"[*] Analyzing process creation events ({len(events_4688)} events)...")
    for ev in events_4688:
        proc_path = ev.get("NewProcessName") or ev.get("ProcessName") or ""
        proc_name = Path(proc_path).name.lower()
        parent = (ev.get("ParentProcessName") or "").lower()
        user = ev.get("SubjectUserName", "UNKNOWN")
        ts = ev.get("TimeCreated", "")
        cmdline = ev.get("CommandLine", ev.get("ProcessCommandLine", ""))

        if proc_name in SUSPICIOUS_PROCESSES:
            alerts.append({
                "type": "Known Malware Process",
                "severity": "Critical",
                "timestamp": ts,
                "target_user": user,
                "detail": f"Known malware '{proc_name}' executed by '{user}' (parent: {Path(parent).name}). CMD: {str(cmdline)[:100]}",
                "event_ids": [4688],
                "process": proc_path,
            })
        elif proc_name in LOLBAS_PROCESSES:
            # Only flag if unusual parent or suspicious cmdline
            suspicious_cmd = any(kw in str(cmdline).lower() for kw in [
                "http", "ftp", "encodedcommand", "-enc", "frombase64", "iex", "downloadstring",
                "bypass", "hidden", "noprofile", "invoke-expression"
            ])
            if suspicious_cmd:
                alerts.append({
                    "type": "LOLBaS Abuse",
                    "severity": "High",
                    "timestamp": ts,
                    "target_user": user,
                    "detail": f"LOLBaS '{proc_name}' with suspicious args by '{user}': {str(cmdline)[:120]}",
                    "event_ids": [4688],
                    "process": proc_path,
                })
    return alerts


# ─── REPORT GENERATION ────────────────────────────────────────────────────────

def severity_color(sev: str) -> str:
    return {"Critical": "#ff4444", "High": "#ff8800", "Medium": "#ffdd00", "Low": "#00d4ff", "Info": "#aaaaaa"}.get(sev, "#fff")


def generate_html_report(all_alerts: list[dict], output_path: str) -> None:
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()
    from collections import Counter as C
    counts = C(a["severity"] for a in all_alerts)
    total = len(all_alerts)

    timeline_rows = ""
    for i, a in enumerate(all_alerts, 1):
        sc = severity_color(a["severity"])
        ts = a.get("timestamp", "")[:19].replace("T", " ")
        eids = ", ".join(str(e) for e in a.get("event_ids", []))
        timeline_rows += f"""
        <tr>
          <td style="color:#8892b0;font-size:12px;white-space:nowrap">{ts}</td>
          <td><span style="background:{sc};color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:11px">{a['severity']}</span></td>
          <td style="color:#00d4ff;font-size:13px">{a['type']}</td>
          <td style="color:#e0e0e0;font-size:12px">{a['detail']}</td>
          <td style="color:#8892b0;font-size:11px">{a.get('target_user', a.get('source_ip',''))}</td>
          <td style="color:#4a5568;font-size:11px">{eids}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Event Log Analysis — {hostname}</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:#020c1b; color:#ccd6f6; font-family:'Segoe UI',monospace; padding:30px; }}
  h1 {{ color:#00d4ff; font-size:26px; letter-spacing:2px; margin-bottom:4px; }}
  .sub {{ color:#8892b0; font-size:13px; margin-bottom:24px; }}
  .cards {{ display:flex; gap:20px; flex-wrap:wrap; margin-bottom:28px; }}
  .card {{ background:#0a192f; border:1px solid #1e3a5f; border-radius:8px; padding:14px 22px; }}
  .card .lbl {{ color:#8892b0; font-size:11px; text-transform:uppercase; letter-spacing:1px; }}
  .card .val {{ font-size:22px; font-weight:bold; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th {{ background:#0a192f; color:#00d4ff; padding:10px; font-size:11px; text-transform:uppercase; letter-spacing:1px; border-bottom:2px solid #1e3a5f; text-align:left; }}
  td {{ padding:9px 10px; border-bottom:1px solid #0d2137; vertical-align:top; }}
  tr:hover td {{ background:#0d2137; }}
  .section {{ color:#00d4ff; font-size:15px; margin:28px 0 10px; border-bottom:1px solid #1e3a5f; padding-bottom:6px; text-transform:uppercase; letter-spacing:2px; }}
  .empty {{ color:#00ff88; text-align:center; padding:30px; font-size:16px; }}
  footer {{ margin-top:36px; color:#4a5568; font-size:12px; text-align:center; border-top:1px solid #1e3a5f; padding-top:14px; }}
</style>
</head>
<body>
<h1>WINDOWS EVENT LOG ANALYZER</h1>
<div class="sub">Attack Pattern Detection Report — {hostname} — {timestamp}</div>
<div class="cards">
  <div class="card"><div class="lbl">Total Alerts</div><div class="val" style="color:#00d4ff">{total}</div></div>
  <div class="card"><div class="lbl">Critical</div><div class="val" style="color:#ff4444">{counts['Critical']}</div></div>
  <div class="card"><div class="lbl">High</div><div class="val" style="color:#ff8800">{counts['High']}</div></div>
  <div class="card"><div class="lbl">Medium</div><div class="val" style="color:#ffdd00">{counts['Medium']}</div></div>
</div>
<div class="section">Attack Timeline</div>
{"<table><thead><tr><th>Timestamp</th><th>Severity</th><th>Attack Type</th><th>Detail</th><th>User/Source</th><th>Event IDs</th></tr></thead><tbody>" + timeline_rows + "</tbody></table>" if all_alerts else '<div class="empty">No attack patterns detected.</div>'}
<footer>TrustIT — Log Analyzer v1.0 | {timestamp}</footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] HTML report: {output_path}")


def generate_json_report(all_alerts: list[dict], output_path: str) -> None:
    report = {
        "generated": datetime.datetime.now().isoformat(),
        "hostname": socket.gethostname(),
        "total_alerts": len(all_alerts),
        "alerts": all_alerts,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"[+] JSON report: {output_path}")


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    hours_back = 24
    if len(sys.argv) > 1:
        try:
            hours_back = int(sys.argv[1])
        except ValueError:
            pass

    print("=" * 60)
    print("  WINDOWS EVENT LOG ANALYZER v1.0 — TrustIT")
    print(f"  Host: {socket.gethostname()}")
    print(f"  Analyzing last {hours_back}h of Security events")
    print("=" * 60)

    # Collect events
    events_4625 = get_events(EID_LOGON_FAILURE,   hours_back=hours_back)
    events_4672 = get_events(EID_SPECIAL_LOGON,   hours_back=hours_back)
    events_4688 = get_events(EID_PROCESS_CREATE,  hours_back=hours_back)
    events_4720 = get_events(EID_ACCOUNT_CREATED, hours_back=hours_back)
    events_4624 = get_events(EID_LOGON_SUCCESS,   hours_back=hours_back)
    events_4740 = get_events(EID_ACCOUNT_LOCKED,  hours_back=hours_back)
    events_1102 = get_events(EID_AUDIT_CLEARED,   hours_back=hours_back)

    # Run detections
    all_alerts: list[dict] = []
    all_alerts.extend(detect_brute_force(events_4625))
    all_alerts.extend(detect_privilege_escalation(events_4672, events_4688))
    all_alerts.extend(detect_lateral_movement(events_4624))
    all_alerts.extend(detect_account_creation(events_4720))
    all_alerts.extend(detect_audit_log_cleared(events_1102))
    all_alerts.extend(detect_account_lockouts(events_4740))
    all_alerts.extend(detect_suspicious_processes_in_events(events_4688))

    # Sort by severity then timestamp
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    all_alerts.sort(key=lambda x: (sev_order.get(x.get("severity", "Info"), 4), x.get("timestamp", "")))

    print(f"\n[SUMMARY] {len(all_alerts)} alerts generated")
    for s in ("Critical", "High", "Medium", "Low"):
        c = sum(1 for a in all_alerts if a.get("severity") == s)
        if c:
            print(f"  {s}: {c}")

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    script_dir = Path(__file__).parent
    generate_html_report(all_alerts, str(script_dir / f"log_analysis_{ts}.html"))
    generate_json_report(all_alerts, str(script_dir / f"log_analysis_{ts}.json"))

    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
