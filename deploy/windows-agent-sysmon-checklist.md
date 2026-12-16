# Windows agent + Sysmon — install checklist

Goal: the Windows 11 side of the Dell G15 reporting to the Wazuh manager,
with Sysmon providing the process/command-line telemetry the custom rules
need. Work through top to bottom; every step is a checkbox on purpose.

Prerequisites: the Wazuh server is up (see `wazuh-server-install.md`) and you
know its IP address — that's `MANAGER_IP` below. You need an **elevated**
PowerShell on the Windows machine.

## 1. Install the Wazuh agent

- [ ] In the dashboard: **Agents → Deploy new agent → Windows** (the wizard
      generates the exact command with your manager's IP filled in). It looks
      like this — run it in elevated PowerShell:

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.2-1.msi -OutFile $env:tmp\wazuh-agent.msi
msiexec.exe /i $env:tmp\wazuh-agent.msi /q WAZUH_MANAGER="MANAGER_IP" WAZUH_AGENT_GROUP="default" WAZUH_AGENT_NAME="dell-g15-win"
```

- [ ] Start the agent:

```powershell
NET START WazuhSvc
```

- [ ] Dashboard → Agents: `dell-g15-win` shows **Active**. (If it sits at
      "Never connected", work through `agent-enrollment.md` → Troubleshooting.)

## 2. Install Sysmon with the lab config

- [ ] Download Sysmon from Microsoft Sysinternals and unzip, e.g. to
      `C:\Tools\Sysmon\`:

```powershell
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile $env:tmp\Sysmon.zip
Expand-Archive $env:tmp\Sysmon.zip -DestinationPath C:\Tools\Sysmon
```

- [ ] Copy `deploy/sysmon-config.xml` from this repo to `C:\Tools\Sysmon\`.
- [ ] Install Sysmon with the lab config:

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i sysmon-config.xml
```

- [ ] Verify it's running and logging:

```powershell
Get-Service Sysmon64
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
```

## 3. Tell the agent which Windows logs to ship

The stock agent already collects the Security channel. The lab rules also
need **Sysmon**, **PowerShell**, and **Defender** events. Add these
`<localfile>` blocks to `C:\Program Files (x86)\ossec-agent\ossec.conf`,
inside the `<ossec_config>` element:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

- [ ] Restart the agent so it picks the config up:

```powershell
Restart-Service WazuhSvc
```

## 4. Turn on the Security auditing the rules assume

Failed-logon (4625) and account-creation (4720) events only exist if audit
policy logs them. On a home machine they usually do — verify, don't assume:

```powershell
auditpol /get /subcategory:"Logon/Logoff"
auditpol /get /subcategory:"User Account Management"
```

- [ ] If either shows "No Auditing", enable it (elevated):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
```

## 5. Smoke test

- [ ] Open PowerShell and run: `whoami; ipconfig`
- [ ] Within ~a minute, the dashboard (Discover, agent `dell-g15-win`)
      shows Sysmon events — the raw material for rules 100107/100108.
- [ ] Now run the simulations in `test-cases/` one at a time and confirm
      each expected alert appears. Start with TC02 (EICAR) — it's the
      fastest end-to-end proof the pipeline works.
