# TC01 — Failed-logon burst (brute force)

**MITRE ATT&CK:** T1110 (Windows) · T1110.001 Password Guessing (SSH)
**Expected alert:** rule **100104** (Windows, level 10) and/or rule **100106** (SSH, level 10)
**Also fires (by design):** helper rules 100103 / 100105 at level 3 — individual failures being counted.

## What this proves

The two-stage brute-force pattern used across the industry: log every
failure cheaply, alert only when a threshold is crossed (8 failures / 120 s
per account on Windows; 6 / 120 s per source IP for SSH).

## Windows variant — run on the Windows agent

In a normal (non-elevated) PowerShell. This attempts network logons to your
own machine with a wrong password — nothing succeeds, nothing changes:

```powershell
1..10 | ForEach-Object {
  net use \\127.0.0.1\IPC$ /user:labtest WrongPassword123! 2>$null
  net use \\127.0.0.1\IPC$ /delete 2>$null
}
```

Each attempt generates a Security **4625** (failed logon, type 3) for the
nonexistent account `labtest`.

## Linux variant — run against the Kali agent's sshd

```bash
sudo apt install -y sshpass   # one-time
for i in $(seq 1 8); do
  sshpass -p 'WrongPassword123!' ssh -o StrictHostKeyChecking=no \
    -o ConnectTimeout=3 labtest@127.0.0.1 true 2>/dev/null
done
```

Each attempt lands an `sshd: Failed password` / `Invalid user` line in
`/var/log/auth.log`, which the agent ships to the manager.

## Expected result

Within a minute of the burst finishing:

- Dashboard shows **rule 100104**, level 10:
  *"Possible brute force: multiple failed logons against account labtest"*
  (Windows) — and/or **rule 100106**, level 10:
  *"Possible SSH brute force from 127.0.0.1"*.
- Below them in the timeline you'll see the level-3 helper alerts — that's
  the counting layer working as intended, not noise to tune away.

## Cleanup

None. Failed logons leave no state. (If `net use` ever reports a lingering
connection, `net use * /delete` clears it.)

## Tuning note

Fail the Windows burst with only 4 attempts: no level-10 alert should fire.
That negative check matters — a threshold you've never seen *not* fire is a
threshold you don't actually understand.
