# SOC Simulator: SIEM · SOAR · VAPT · Adversary Emulation

[![Test & deploy](https://github.com/Yashpreeth/soc-simulator/actions/workflows/pages.yml/badge.svg)](https://github.com/Yashpreeth/soc-simulator/actions/workflows/pages.yml)

### ▶ Live demo: **https://yashpreeth.github.io/soc-simulator/**

The demo runs the detection engine, SOAR playbooks and attack simulator **entirely in your browser**
(a JavaScript port of the Python pipeline, using the same rule and playbook files). The VAPT findings
and reports shown there are generated on every push by the **real Python scanner** running against the
bundled vulnerable lab in GitHub Actions. Live scanning and real log collection need the self-hosted
version below, because browsers can't open raw sockets or listen for syslog.

![dashboard](docs/dashboard.png)

A self-contained Security Operations Center you can run on a laptop and also point at real systems.
It ingests live logs, detects attacks with Sigma-style rules mapped to MITRE ATT&CK, correlates
multi-stage intrusions, responds automatically with playbooks, scans your own assets for
vulnerabilities and generates pentest reports. A built-in adversary emulator and a deliberately
vulnerable lab let you practise both sides: **red** (attack/scan) and **blue** (detect/respond).

```
               ┌──────────────── COLLECTION ────────────────┐
  auth.log ───►│ FileTailer (tail -F, rotation-safe)        │
  access.log ─►│ Syslog UDP :5514  (rsyslog, firewalls)     │──► Parsers ──► Threat Intel ──► SQLite
  *.jsonl ────►│ HTTP  POST /api/ingest  (agents, scripts)  │   (normalize)   (IOC tagging)   (events)
               └────────────────────────────────────────────┘                     │
                                                                                   ▼
   ┌──────────── DETECTION ENGINE ─────────────┐        ┌──────────── SOAR ─────────────┐
   │ match       single-event signatures       │ alert  │ enrich_ip · collect_context   │
   │ aggregate   threshold / distinct-count    │──────► │ block_ip · disable_user       │──► cases, blocklist,
   │ correlation multi-stage sequences (joins) │◄─────┐ │ isolate_host · create_case    │    webhooks (Slack/Teams)
   └───────────────────────────────────────────┘ alerts│ notify · escalate · set_status│
                     │                    feed back ───┘└───────────────────────────────┘
                     ▼
   Dashboard (real-time SSE) ◄── REST API ──► VAPT engine: scope → ports → services → CVEs → web → report
                                         ──► Attack simulator (8 MITRE-mapped scenarios)
```

## What's inside

| Module | What it does |
|---|---|
| **Ingestion** | Parses sshd/sudo/useradd syslog, Apache/Nginx combined logs, iptables/UFW, Windows Security + Sysmon JSON (winlogbeat style), and generic JSON. Normalizes fields to an ECS-like schema. |
| **Detection** | 39 rules across Linux, web, network, Windows, threat-intel and correlation. Field modifiers: `contains`, `re`, `cidr`, `gte`, `in`, `not`, `any` and more. Alerts are grouped and de-duplicated per entity with cooldowns, so one attacker doesn't create 500 alerts. |
| **Correlation** | Ordered chains such as *brute force → successful login*, *recon → exploit*, *credential dump → persistence* and *IOC → login*, joined on IP or host within a time window. |
| **Threat intel** | IOC feed (IPs, CIDRs, domains with parent matching, hashes) matched at ingest. Optional AbuseIPDB reputation lookups. |
| **SOAR** | YAML playbooks with triggers and conditional steps. Destructive actions are **dry-run by default**. Cases are grouped by entity, with priority and SLA. Exports a firewall-consumable blocklist (`/api/blocklist`). |
| **VAPT** | Scope-enforced TCP scanner and banner grabbing. Version→CVE matching (regreSSHion, vsftpd backdoor, Apache 2.4.49/50, Log4Shell-era stacks…). Checks for unauthenticated Redis, Elasticsearch, Docker API and Memcached, anonymous FTP, and exposed SMB/RDP/databases. TLS checks cover trust, expiry, TLS 1.0/1.1 and weak ciphers. Web scanning covers headers, cookies, CORS, methods, sensitive files (with soft-404 detection), a crawler, and probes for XSS, error- and boolean-based SQLi, LFI, command injection and open redirects. Reports come as HTML, Markdown or JSON. |
| **Simulator** | Brute force, port scan and sweep, web attack chain, Windows kill chain (PowerShell → Mimikatz → persistence → PsExec → log wipe), Linux post-exploitation, C2 beaconing, benign noise, and a full APT campaign. |
| **Lab** | Intentionally vulnerable Flask app with 9 vulnerability classes, plus unauthenticated Redis (Docker). Its access log feeds the SIEM, so **your scans trigger your own detections** (purple teaming). |

## Quick start (local, about 2 minutes)

```bash
pip install -r requirements.txt

# terminal 1: the SOC
python -m socsim serve                      # → http://127.0.0.1:8000

# terminal 2: the vulnerable target (binds to 127.0.0.1 only)
python lab/vulnapp/app.py                   # → http://127.0.0.1:5001

# terminal 3: attack it
python -m socsim simulate apt_campaign      # synthetic APT → watch alerts stream in
python -m socsim scan http://127.0.0.1:5001/ --profile web --report reports/lab.html
```

Open the dashboard and work the incident: **Overview** → click an alert → read the enrichment and
SOAR actions → pivot in **Hunt** (search `198.51.100.77`) → set status and add notes → close the **Case**.

### Docker (full lab with isolated network)

```bash
docker compose up --build
# Dashboard: http://127.0.0.1:8000
# In the VAPT tab scan: 172.28.0.10 (web app, port 5001) and 172.28.0.11 (unauthenticated Redis)
```

## Using it for real (not just simulation)

1. **Point it at real logs.** Edit `config/settings.yaml`:
   ```yaml
   ingest:
     files:
       - {path: /var/log/auth.log, parser: auth}
       - {path: /var/log/nginx/access.log, parser: web}
       - {path: /var/log/ufw.log, parser: firewall}
   ```
   Run as a user in the `adm` group (Debian/Ubuntu) so it can read them.
2. **Forward syslog from other machines and network gear.** On each Linux host:
   `echo '*.* @SOC_IP:5514' | sudo tee /etc/rsyslog.d/90-socsim.conf && sudo systemctl restart rsyslog`.
   Firewalls (pfSense, OPNsense, FortiGate, MikroTik) can send syslog to UDP 5514.
3. **Windows.** Ship Security/Sysmon events with winlogbeat or NXLog as JSON lines to a file, then tail it with `parser: json`.
   You can also POST them to `/api/ingest`. Install Sysmon (SwiftOnSecurity config) for event 10 (LSASS access) and richer 4688.
4. **Use your own threat intel.** Append to `intel/iocs.txt` (`type,value,description,confidence`), or export from MISP, OTX or abuse.ch.
   Set `ABUSEIPDB_API_KEY` for live reputation. Then click **Hot-reload**.
5. **Alerting.** Set `SOCSIM_WEBHOOK` to a Slack, Teams or Discord incoming webhook.
6. **Enforcement (only after tuning!).** Run in `dry_run: true` for at least a week, review false positives, and add
   `never_block` entries for your VPN, monitoring and scanners. Then set `dry_run: false`. `block_ip` uses `iptables` when running as root.
   Otherwise, have your firewall consume `http://SOC:8000/api/blocklist` as an external IP list.
7. **VAPT scope.** `vapt.scope` is your rules of engagement. Add only assets you own or have **written authorisation**
   to test. Everything else is refused (try scanning `8.8.8.8`). Use `vapt.proxy: http://127.0.0.1:8080` to route web tests through Burp or ZAP.

> **Hardening the SOC itself.** The API has no authentication, because it is designed for localhost or a trusted
> management network. If you expose it, put it behind a reverse proxy with SSO/mTLS (e.g. nginx + oauth2-proxy)
> and keep `server.host: 127.0.0.1`.

## Writing detections

```yaml
- id: WEB-011
  title: "Spring4Shell probe from {src_ip}"          # {field} placeholders render from the event
  severity: critical
  mitre: [T1190]
  match:
    event_type: http_request
    url_decoded|re: "class\\.module\\.classLoader"
```

Threshold rule:

```yaml
  match: {event_type: auth_failure}
  aggregate: {group_by: [src_ip, host], threshold: 10, window: 60, distinct: user, cooldown: 300}
```

Correlation rule:

```yaml
  join: src_ip
  window: 900
  sequence:
    - rule: [LNX-001, WIN-001]          # step 1: an alert from one of these rules
    - match: {event_type: auth_success} # step 2: an event, same src_ip, within 900s
```

Test a rule against historical logs: `python -m socsim ingest /var/log/auth.log --parser auth` (retro-hunt).

## Writing playbooks

```yaml
- id: PB-RANSOMWARE
  trigger: {rule_ids: [WIN-005, WIN-003], min_severity: high}
  steps:
    - action: isolate_host
    - action: create_case
      with: {assignee: incident-response}
    - action: block_ip
      if: {external_ip: true, verdict_in: [malicious, suspicious]}
```

Actions: `enrich_ip`, `collect_context`, `block_ip`, `disable_user`, `isolate_host`, `create_case`,
`notify`, `set_status`, `escalate`. Add your own in `socsim/soar/engine.py` (one method each). This is
where you wire in a real EDR (CrowdStrike/Defender containment API), AD (`Disable-ADAccount`) or ticketing (Jira/ServiceNow).

## Training exercises (Tier 1 → Tier 3)

1. **Triage.** Run `ssh_bruteforce`. Is it a true positive? Did the attacker get in? Which account? What did SOAR do?
2. **Noise vs signal.** Run `benign` five times, then `web_attack`. Use only Hunt to reconstruct the attacker's timeline.
3. **Kill chain.** Run `windows_intrusion`. Map every alert to an ATT&CK tactic and write the incident report in the case notes.
4. **Detection engineering.** Disable `WIN-003` and rerun. Which correlation breaks? Write a new rule for `rundll32 comsvcs.dll MiniDump`.
5. **Tuning.** Lower `WEB-006` threshold to 5 and run `benign` traffic. Measure false positives, then justify the right value.
6. **Purple team.** Scan the lab (`/api/scans`). Which scanner probes were detected and which were missed? Close the gaps with new rules.
7. **Remediation.** Fix each lab vulnerability in `lab/vulnapp/app.py` (parameterised SQL, escaping, allowlists). Re-scan until the report is clean.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/stream` | Server-Sent Events: events, alerts, actions, findings, scans |
| POST | `/api/ingest` | `{"lines": [...], "parser": "auto"}` |
| GET/PATCH | `/api/alerts`, `/api/alerts/{id}` | list/filter; set status, add notes |
| GET/PATCH | `/api/cases`, `/api/cases/{id}` | case management |
| POST | `/api/simulate` | `{"scenario": "apt_campaign", "delay": 0.05}` |
| POST/GET | `/api/scans`, `/api/scans/{id}/report?fmt=html\|md\|json` | VAPT |
| GET | `/api/rules`, `/api/mitre`, `/api/top`, `/api/stats`, `/api/blocklist` | analytics |
| POST | `/api/reload` | hot-reload rules, playbooks and IOCs |

Interactive docs: `http://127.0.0.1:8000/docs`.

## Project layout

```
socsim/
  ingest/      parsers.py (log normalization), collectors.py (tail -F, syslog UDP)
  detection/   engine.py (match / aggregate / correlation)
  intel/       enrich.py (IOC matching, reputation)
  soar/        engine.py (playbook runner + response actions)
  vapt/        scope.py, portscan.py, services.py, signatures.yml, webscan.py, runner.py, report.py
  simulator/   scenarios.py (adversary emulation)
  api/         app.py (FastAPI + SSE), static/index.html (dashboard)
  core.py      pipeline wiring        __main__.py  CLI
rules/         *.yml detection content       playbooks/  *.yml SOAR
intel/iocs.txt threat intel feed             lab/vulnapp vulnerable practice target
pages/demo.js  in-browser engine for the GitHub Pages demo
scripts/build_pages.py  builds the static site (YAML→JSON, real lab scan, reports)
tests/         27 tests (parsers, detections, SOAR, scope, signatures, web scanner vs lab)
```

## Honest limitations (what a commercial stack adds)

- **Scale.** SQLite plus an in-process engine handles thousands of EPS on one box. For more, swap storage for OpenSearch or ClickHouse and put Kafka in front.
- **Scanning depth.** This is a fast, safe first pass. It is not a replacement for Nmap NSE, Nuclei templates, Burp Pro or manual testing.
  Version-based CVE matches can be wrong on distros that backport patches; always verify.
- **Detection.** Rules are signature- and behaviour-based. Add UEBA/baselining (e.g. per-user login-hour anomalies) as your next module.

## GitHub Pages demo

`.github/workflows/pages.yml` runs the test suite, then `scripts/build_pages.py`. That script converts the
rules, playbooks and IOCs to JSON, starts the lab app, scans it with the real VAPT engine, writes the
HTML/MD/JSON reports and copies the dashboard with `pages/demo.js` injected. `demo.js` intercepts the
dashboard's `/api/*` calls and runs everything client-side. Build locally: `python scripts/build_pages.py`,
then `python -m http.server -d _site`.

## Legal

The VAPT module and the lab are for systems you own or are explicitly authorised to test. Unauthorised
scanning is a crime in most jurisdictions (CFAA, UK Computer Misuse Act, India IT Act §43/66, …). The scope
guard is a safety net, not a permission slip.
