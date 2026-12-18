# Home SOC Lab — Wazuh Mini-SOC

A complete, self-hosted Security Operations Centre for one home network:
a **Wazuh single-node server** (manager + indexer + dashboard) watching
**Windows and Kali Linux agents**, with **Sysmon** supplying deep Windows
telemetry, **8 hand-written detection rules mapped to MITRE ATT&CK**, and a
set of **safe attack simulations** that prove every detection actually fires.

Built to be deployed on hardware I already own — a Dell G15 5530 laptop
(Windows 11 / Kali dual boot) — and to demonstrate, end-to-end, what a SOC
analyst actually does: collect telemetry, write detections, test them with
known attacks, and tune out the noise.

> **Status:** deployment kit, fully tested offline (XML/rule structure
> validated by the pytest suite in `tests/`). The live deployment runs on my
> own lab machines; every simulation in `test-cases/` is written to run
> *only* there.

---

## Architecture

```mermaid
flowchart LR
    subgraph dell["Dell G15 5530 — dual boot"]
        win["Windows 11 side<br/>Wazuh agent + Sysmon<br/>Security / PowerShell / Defender logs"]
        kali["Kali Linux side<br/>Wazuh agent<br/>auth.log (sshd, sudo)"]
    end

    subgraph server["Wazuh single-node server<br/>(Linux VM or spare host)"]
        mgr["Wazuh Manager<br/>decoders + rules<br/>custom rules 100100–100110"]
        idx["Wazuh Indexer<br/>alert & event storage"]
        dash["Wazuh Dashboard<br/>:443"]
        mgr --> idx --> dash
    end

    win -- "events :1514" --> mgr
    kali -- "events :1514" --> mgr
    analyst["Analyst (me)<br/>browser"] --> dash
```

### What each component does

| Component | Role |
|---|---|
| **Wazuh manager** | Receives agent events, decodes them into fields, evaluates stock + custom rules, generates alerts. The brain. |
| **Wazuh indexer** | OpenSearch-based store for alerts and archived events; what makes "show me every failed logon this week" a one-line query. |
| **Wazuh dashboard** | Web UI for alert triage, agent health, MITRE ATT&CK view, and hunting. |
| **Wazuh agent** (Windows) | Ships Security, Sysmon, PowerShell and Defender event channels; also does file-integrity monitoring and vulnerability detection. |
| **Wazuh agent** (Kali) | Ships `auth.log` and system logs — the input for the SSH brute-force detection. |
| **Sysmon** (Windows) | Microsoft Sysinternals driver/service that logs what Windows' own auditing misses: process creation *with full command lines*, LSASS access, network connections per process, DNS queries, file creation. Configured by `deploy/sysmon-config.xml`. |

---

## Skills demonstrated

`SIEM administration` · `Wazuh (manager, indexer, dashboard, agents)` ·
`Sysmon configuration` · `Windows event log analysis` · `log analysis & decoder writing` ·
`detection engineering (custom rules, thresholds, tuning)` ·
`MITRE ATT&CK mapping` · `attack simulation / detection validation` ·
`Docker deployment` · `Linux administration`

---

## Detection rules

All in [`rules/local_rules.xml`](rules/local_rules.xml). Each rule carries
its ATT&CK technique as a comment *and* in the `<mitre>` block, so it shows
up correctly in the dashboard's ATT&CK view. Frequency rules sit on top of
level-3 "helper" rules — log everything, alert on the pattern.

| Rule | Level | Detection | MITRE ATT&CK | Proven by |
|---|---|---|---|---|
| 100100 | 12 | Process opens `lsass.exe` with memory-read access (Sysmon 10) | T1003.001 LSASS Memory | TC07 (optional) |
| 100101 | 12 | `vssadmin`/`wbadmin` shadow-copy deletion, `bcdedit` recovery tamper | T1490 Inhibit System Recovery | TC05 |
| 100102 | 10 | PowerShell with encoded command / download cradle / hidden window | T1059.001 PowerShell | TC04 |
| 100104 | 10 | 8+ failed Windows logons per account in 120 s | T1110 Brute Force | TC01 |
| 100106 | 10 | 6+ failed SSH logins per source IP in 120 s | T1110.001 Password Guessing | TC01 |
| 100108 | 7 | 5+ discovery commands per user in 60 s | T1033 · T1087 · T1016 Discovery | TC03 |
| 100109 | 8 | Local account created (Security 4720) | T1136.001 Local Account | TC06 |
| 100110 | 10 | Defender malware detection forwarded to the SIEM (incl. EICAR) | T1204.002 Malicious File | TC02 |

Plus [`rules/local_decoder.xml`](rules/local_decoder.xml): a worked example
of teaching Wazuh a log format it has never seen (fields extracted with a
regex decoder, parent/child decoder pattern) — the skill you need the first
time a real application logs in its own dialect.

---

## Deployment guide

Full detail lives in `deploy/`; this is the shape of it.

### 1. Server (30–45 min)

Pick a path from [`deploy/wazuh-server-install.md`](deploy/wazuh-server-install.md):

- **Docker (recommended):** `deploy/install-wazuh-docker.sh` automates it —
  host tuning (`vm.max_map_count`), clone `wazuh-docker` single-node,
  generate certificates, `docker compose up -d`. Needs 4 vCPU / 8 GB RAM.
- **All-in-one installer:** `wazuh-install.sh -a` on a fresh Ubuntu host.

Then copy in the lab rules and restart the manager:

```bash
cp rules/local_rules.xml   /var/ossec/etc/rules/
cp rules/local_decoder.xml /var/ossec/etc/decoders/
systemctl restart wazuh-manager        # or: docker compose restart wazuh.manager
```

Open the dashboard at `https://<server-ip>` and confirm the manager is
healthy before touching an endpoint.

### 2. Windows agent + Sysmon (20 min)

Work through [`deploy/windows-agent-sysmon-checklist.md`](deploy/windows-agent-sysmon-checklist.md):
install the agent from the dashboard's deploy wizard, install Sysmon with
`deploy/sysmon-config.xml` (a trimmed SwiftOnSecurity-style baseline), add
the Sysmon/PowerShell/Defender event channels to the agent config, and
verify the audit policies that produce Events 4625/4720.

### 3. Kali agent (10 min)

Per [`deploy/agent-enrollment.md`](deploy/agent-enrollment.md): install the
`.deb`, enrol with `agent-auth -m <MANAGER_IP>`, start the service. Confirm
both agents show **Active** (`agent_control -l` on the manager).

### 4. Prove it works (30 min)

Run the simulations in [`test-cases/`](test-cases/) in order — TC02 (EICAR)
first as the smoke test, then TC01, TC03–TC06, and TC07 only if you have a
VM to burn. Every test names the exact rule and level you should see in the
dashboard. If an alert doesn't fire, the test file tells you how to tell a
collection problem from a rule problem — that distinction is the job.

---

## Repository structure

```
home-soc-lab/
├── README.md
├── deploy/
│   ├── wazuh-server-install.md        # server: Docker + bare-metal, exact commands
│   ├── install-wazuh-docker.sh        # automated Docker deployment
│   ├── windows-agent-sysmon-checklist.md
│   ├── sysmon-config.xml              # trimmed SwiftOnSecurity-style baseline
│   └── agent-enrollment.md            # Windows/Kali enrollment + troubleshooting
├── rules/
│   ├── local_rules.xml                # 8 detections (+3 helpers), MITRE-mapped
│   └── local_decoder.xml              # example custom decoder
├── test-cases/
│   ├── README.md                      # safety rules + index
│   └── tc01…tc07 *.md                 # one simulation per detection
└── tests/
    └── test_lab_files.py              # offline structural validation (pytest)
```

## Tests

```bash
python -m pytest tests/ -v
```

Validates that every XML artefact is well-formed, every rule has an ID,
level, description and matching MITRE comment + `<mitre>` block, frequency
rules reference real helpers, and every rule the test cases promise exists.
No live manager needed.

## Safety & scope

This is a **defensive** lab. The simulations generate attack *telemetry* on
machines I own, using benign or reversible actions: failed logons against a
nonexistent account, the standard EICAR test string, read-only discovery
commands, an encoded PowerShell one-liner that writes a text file, a
shadow-copy command deliberately run without the rights to succeed, and a
throwaway account that is deleted in the same exercise. The one test that
touches real credential material (TC07, LSASS) is optional, VM-only, and
written to destroy its own output immediately. Nothing here is for use on
anyone else's systems.

## Roadmap

- Active response: auto-block a source IP after rule 100106 fires twice.
- Forward the manager's alerts to a ticketing channel (email/Telegram) so
  the lab pages me like a real SOC would.
- Add a third agent (Linux server VM) and detections for web-shell and
  cron persistence techniques.
- Sigma versions of the custom rules, so the detections are portable to
  other SIEMs.
