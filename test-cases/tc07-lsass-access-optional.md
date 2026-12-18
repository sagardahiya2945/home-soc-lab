# TC07 (OPTIONAL, VM-only) — LSASS access with ProcDump

**MITRE ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory
**Expected alert:** rule **100100** (level 12)

## ⚠️ Read this first

- **VM only.** Do this inside a throwaway Windows VM with a snapshot taken
  first — never on the Windows install you actually use.
- A real LSASS dump **contains credential material** for every logged-on
  user. The dump file is a secret the moment it exists: create it, see the
  alert, **delete it immediately** (step 3), revert the snapshot.
- ProcDump is a legitimate Microsoft Sysinternals tool; using it on LSASS
  is also exactly what credential-theft malware does. That overlap is why
  the detection exists — and why this test is optional and fenced off from
  the rest.

## What this proves

Rule 100100 is the lab's highest-value detection and the only one that can't
be exercised by a harmless command line: it needs Sysmon Event ID 10, a
process actually opening `lsass.exe` with a memory-read access mask. The lab
Sysmon config watches for precisely that (and excludes Defender/csrss/
svchost so the alert stays meaningful).

## Steps — inside the snapshotted Windows VM (agent + Sysmon installed)

```powershell
# 1. ProcDump ships with the Sysmon download; or fetch it on its own:
#    https://download.sysinternals.com/files/Procdump.zip  → C:\Tools\Sysmon\

# 2. Elevated PowerShell — dump LSASS to a file in Temp
cd C:\Tools\Sysmon
.\procdump.exe -accepteula -ma lsass.exe $env:TEMP\lsass-test.dmp

# 3. IMMEDIATELY delete the dump — it holds live credential material
Remove-Item $env:TEMP\lsass-test.dmp -Force
```

## Expected result

Dashboard shows **rule 100100**, level 12:
*"Possible LSASS credential dumping: …procdump.exe opened lsass.exe with
memory access 0x…"* — Sysmon Event 10 with a GrantedAccess mask from the
rule's list (ProcDump typically requests full access).

## Cleanup

Dump deleted in step 3. Then revert the VM snapshot — belt and braces, so
nothing from this test persists anywhere.

## If it doesn't fire

Open the raw Sysmon Event 10 in the dashboard and read the actual
`GrantedAccess` value ProcDump used on your Windows build; if it's a mask
the rule doesn't list yet, you've just done real detection engineering:
add the mask to rule 100100 *and* to the Sysmon config's include list,
document why, and re-run.
