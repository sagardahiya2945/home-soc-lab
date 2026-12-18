# TC04 — Suspicious PowerShell (encoded command)

**MITRE ATT&CK:** T1059.001 Command and Scripting Interpreter: PowerShell
**Expected alert:** rule **100102** (level 10)

## What this proves

`-EncodedCommand` is how real PowerShell malware hides its payload from
casual inspection — the command line shows an opaque Base64 blob instead of
readable code. Rule 100102 fires on the *technique* (encoded command,
download cradles, hidden window, policy bypass), regardless of what the
payload does. So this test's payload is deliberately boring: it writes a
text file that says `WAZUH-LAB-TEST` into your Temp folder.

## Steps — on the Windows agent

```powershell
powershell.exe -EncodedCommand JwBXAEEAWgBVAEgALQBMAEEAQgAtAFQARQBTAFQAJwAgAHwAIABPAHUAdAAtAEYAaQBsAGUAIAAkAGUAbgB2ADoAVABFAE0AUABcAHcAYQB6AHUAaAAtAGwAYQBiAC0AdABlAHMAdAAuAHQAeAB0AA==
```

Decode it yourself before running it (you should *never* run an encoded
command you haven't decoded — including from this repo):

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('JwBXAEEAWgBVAEgALQBMAEEAQgAtAFQARQBTAFQAJwAgAHwAIABPAHUAdAAtAEYAaQBsAGUAIAAkAGUAbgB2ADoAVABFAE0AUABcAHcAYQB6AHUAaAAtAGwAYQBiAC0AdABlAHMAdAAuAHQAeAB0AA=='))
# → 'WAZUH-LAB-TEST' | Out-File $env:TEMP\wazuh-lab-test.txt
```

Sysmon Event ID 1 records the full command line, Base64 and all — which is
exactly what the rule matches on.

## Expected result

1. `%TEMP%\wazuh-lab-test.txt` exists and contains `WAZUH-LAB-TEST`
   (the payload ran, and it was harmless).
2. Dashboard shows **rule 100102**, level 10:
   *"Suspicious PowerShell execution: powershell.exe -EncodedCommand …"*

## Cleanup

```powershell
Remove-Item "$env:TEMP\wazuh-lab-test.txt"
```

## Analyst note

In the dashboard, open the alert and find the full command line, then decode
the Base64 the way you did above. That workflow — alert → recover command
line → decode → judge intent — is the daily reality of PowerShell triage,
and it's why "log the full command line" is the single most valuable line
in the Sysmon config.
