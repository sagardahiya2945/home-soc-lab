# TC05 — Shadow copy deletion attempt

**MITRE ATT&CK:** T1490 Inhibit System Recovery
**Expected alert:** rule **100101** (level 12)

## What this proves

Deleting Volume Shadow Copies is the move ransomware makes *before*
encrypting, so victims can't roll back. Rule 100101 matches the command
line in Sysmon Event ID 1 — and Sysmon logs process creation **whether or
not the command succeeds**. That lets us test the detection safely:

## Steps — on the Windows agent

Run this in a **normal, NON-elevated** PowerShell:

```powershell
vssadmin Delete Shadows /all
```

It will fail — you'll get an error saying you don't have the correct
permissions. **That failure is the test working as designed.** No shadow
copies are deleted (the command never gets the rights to touch them), but
the process creation — image plus full command line — is written to the
Sysmon log and forwarded by the agent.

## Expected result

Dashboard shows **rule 100101**, level 12:
*"Shadow copies / system recovery tampering: vssadmin Delete Shadows /all"* —
the highest level in the lab's custom set, because on a real endpoint this
command succeeding is a drop-everything event.

## Cleanup

None. Nothing was deleted; verify any time with `vssadmin List Shadows`
(you'll see your existing restore points intact).

## ⚠️ The elevated variant — VM only

Running the same command *elevated* really does delete every restore point
on the machine. Only ever do that inside a **disposable VM you snapshotted
first**, never on the Windows install you actually use. The detection
doesn't need it — the unelevated run proves the rule — so the honest
recommendation is: don't.
