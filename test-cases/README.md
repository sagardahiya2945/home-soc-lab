# Test cases — safe attack simulations for your own lab

> ## ⚠️ Run these ONLY on machines you own, inside this lab.
> Every simulation here is designed to be **benign or fully reversible**: the
> payloads do nothing harmful, the one destructive-sounding command (TC05)
> is run *without* elevation so it fails harmlessly while still generating
> the telemetry, and TC07 is optional and VM-only. Do not run any of this on
> a work, college, or anyone else's machine — generating attack telemetry on
> systems you don't own is how you get expelled, fired, or arrested.

Each test case generates the telemetry for one custom rule in
[`../rules/local_rules.xml`](../rules/local_rules.xml), so the lab proves
itself end-to-end: **simulate → Sysmon/event log → agent → manager → alert**.

| ID | Simulation | MITRE ATT&CK | Expected alert |
|---|---|---|---|
| [TC01](tc01-failed-logon-burst.md) | Failed-logon burst (Windows + SSH variants) | T1110 / T1110.001 | Rule **100104** / **100106**, level 10 |
| [TC02](tc02-eicar-test-file.md) | EICAR antivirus test file write | T1204.002 (pipeline check) | Rule **100110**, level 10 |
| [TC03](tc03-discovery-burst.md) | Host/account discovery command burst | T1033 · T1087 · T1016 | Rule **100108**, level 7 |
| [TC04](tc04-suspicious-powershell.md) | PowerShell with encoded (benign) payload | T1059.001 | Rule **100102**, level 10 |
| [TC05](tc05-shadow-copy-deletion.md) | `vssadmin Delete Shadows` (unelevated — fails safe) | T1490 | Rule **100101**, level 12 |
| [TC06](tc06-local-account-creation.md) | Create then delete a throwaway local account | T1136.001 | Rule **100109**, level 8 |
| [TC07](tc07-lsass-access-optional.md) | **Optional, VM-only:** LSASS dump with ProcDump | T1003.001 | Rule **100100**, level 12 |

## How to run a test

1. Confirm the agent shows **Active** in the dashboard.
2. Run the test's commands on the endpoint.
3. In the dashboard: **Security events → filter by agent → sort by time**.
   Alerts normally land within 10–60 seconds.
4. Compare what you see with the test's "Expected alert" section — rule ID,
   level, and description should match.
5. Do the cleanup step. A lab you leave dirty teaches you nothing twice.

## If an alert doesn't fire

- Check the raw event arrived at all (search the dashboard for the Sysmon /
  Security event without filtering by rule). If the event is missing, the
  problem is collection (agent config, audit policy) — see
  `../deploy/windows-agent-sysmon-checklist.md`.
- If the event arrived but no rule matched, validate the rule against the
  real event with `wazuh-logtest` on the manager and adjust the field
  pattern — that loop *is* detection engineering.
