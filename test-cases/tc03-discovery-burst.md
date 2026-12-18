# TC03 — Discovery command burst

**MITRE ATT&CK:** T1033 System Owner/User Discovery · T1087 Account Discovery · T1016 System Network Configuration Discovery
**Expected alert:** rule **100108** (level 7)
**Also fires (by design):** helper rule 100107 at level 3 for each command.

## What this proves

Attackers who land on a host run the same opening sweep every time:
*who am I, what's this machine, who else is here, what's the network?*
One discovery command is normal admin work. Five in under a minute from the
same user is the pattern rule 100108 exists to catch — frequency and
grouping doing the work, not any single "bad" command.

## Steps — on the Windows agent

Run these back-to-back in one PowerShell window (all read-only, all safe):

```powershell
whoami /all
hostname
ipconfig /all
net user
net localgroup administrators
tasklist
```

That's 6 Sysmon Event ID 1 records matching the helper rule's image list
(`whoami.exe`, `ipconfig.exe`, `net.exe` ×2, `tasklist.exe`) inside a few
seconds — comfortably over the 5-in-60-seconds threshold.

## Expected result

Dashboard shows **rule 100108**, level 7:
*"Discovery command burst by \<your user\> — possible post-exploitation enumeration"*,
preceded by the individual level-3 rule 100107 entries it counted.

## Cleanup

None — every command is read-only.

## Tuning note

Run just `whoami` on its own and confirm **no** level-7 alert fires. Then
ask the analyst question: what threshold separates *you administering your
machine* from *something enumerating it*? That judgement call — documented,
defensible, tuned — is the actual skill this lab is teaching.
