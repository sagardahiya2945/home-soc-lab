# TC02 — EICAR antivirus test file

**MITRE ATT&CK:** T1204.002 User Execution: Malicious File (used here purely as a pipeline validation)
**Expected alert:** rule **100110** (level 10)

## What this proves

The EICAR file is the industry's standard "is the AV actually alive?" test:
a 68-byte text string that every antivirus is required to detect as if it
were malware, while being completely harmless — it is not a virus and cannot
do anything. If this alert fires, the whole chain works:
endpoint AV → Windows Event Log → Wazuh agent → manager rule → dashboard.

**Run this test first.** It's the fastest end-to-end smoke test in the lab.

## Steps — on the Windows agent

```powershell
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Set-Content -Path "$env:TEMP\eicar.com" -Value $eicar -NoNewline -Encoding Ascii
```

What happens next, in order:

1. Sysmon logs the file creation (Event 11 — the lab config explicitly
   includes `eicar.com`).
2. Windows Defender detects and quarantines it within seconds, writing
   Event **1116** (and usually 1117, action taken) to
   `Microsoft-Windows-Windows Defender/Operational`.
3. The agent forwards the event; rule 100110 matches.

Don't be surprised if the file has vanished by the time you look — that's
Defender doing its job.

## Expected result

Dashboard shows **rule 100110**, level 10:
*"Defender malware detection: …EICAR…"* against agent `dell-g15-win`.

## Cleanup

Nothing to clean — Defender already quarantined the file. If you want the
quarantine entry gone too: Windows Security → Protection history → remove.

## If it doesn't fire

- Defender disabled or the file written somewhere Defender excludes →
  check Event Viewer for 1116 first. No 1116 = collection problem upstream
  of Wazuh.
- 1116 exists but no alert → confirm the Defender `<localfile>` block from
  the install checklist is in `ossec.conf` and the agent was restarted.
