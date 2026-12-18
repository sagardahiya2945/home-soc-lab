# TC06 — Local account creation

**MITRE ATT&CK:** T1136.001 Create Account: Local Account
**Expected alert:** rule **100109** (level 8)

## What this proves

A brand-new local account is one of the oldest persistence tricks there is:
create `support` / `admin2` / `backup`, use it later, blend in. On a
single-user home machine the detection is almost free of false positives —
*you* know whether you just created an account. Windows records it as
Security Event **4720**, which rule 100109 turns into an alert.

Prerequisite: "User Account Management" auditing enabled — see step 4 of
`../deploy/windows-agent-sysmon-checklist.md`.

## Steps — on the Windows agent, ELEVATED PowerShell

```powershell
# 1. Create the throwaway account
net user labtestuser "LabTest!123" /add

# 2. Confirm it exists
net user labtestuser

# 3. Delete it again — the lab leaves no accounts behind
net user labtestuser /delete
```

## Expected result

Dashboard shows **rule 100109**, level 8:
*"Local account created: labtestuser by \<your admin account\>"*.

(The deletion generates Event 4726, which the lab doesn't alert on — account
*removal* is usually the admin cleaning up. Writing a rule for unexpected
4726s is a good first detection to author yourself.)

## Cleanup

Step 3 above *is* the cleanup. Verify with `net user` — `labtestuser` must
not be listed.

## Analyst note

In a real SOC this alert starts a two-minute triage: who created it (the
subject account in the event), from where, and does a change ticket exist?
In this lab the answer is "me, just now, for TC06" — which is exactly the
point of running simulations with known ground truth.
