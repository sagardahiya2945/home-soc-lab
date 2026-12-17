# Agent enrollment — Windows, Kali Linux, and verification

Enrollment = the agent proving its identity to the manager and receiving its
unique key. Until that handshake happens the agent can send nothing. Two
routes exist; the dashboard wizard (Route 1) is the one to use for this lab.

`MANAGER_IP` below is the Wazuh manager's address (LAN IP, or its Tailscale
100.x.x.x address if the agent must reach it from outside the LAN).

---

## Route 1 — dashboard deploy wizard (recommended)

1. Dashboard → **Agents → Deploy new agent**.
2. Pick the OS (Windows / Linux DEB amd64), type `MANAGER_IP`, give the
   agent a name (`dell-g15-win`, `dell-g15-kali`).
3. Run the command(s) the wizard generates on the endpoint. They install the
   package with the manager address and agent name baked in and register the
   agent automatically over port 1515.
4. Start the agent service (commands in the wizard and in
   `windows-agent-sysmon-checklist.md`).

## Route 2 — manual enrollment with agent-auth (Linux / Kali)

Useful when the endpoint can't reach the dashboard-generated package flow,
and worth doing once by hand to understand what the wizard automates.

```bash
# 1. Install the agent package (Debian/Kali, amd64)
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.2-1_amd64.deb
sudo WAZUH_MANAGER="MANAGER_IP" dpkg -i ./wazuh-agent_4.9.2-1_amd64.deb

# 2. Request a key from the manager's authd (port 1515)
/var/ossec/bin/agent-auth -m MANAGER_IP

# 3. Enable and start
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

On the Kali side of the Dell, also confirm sshd logs to `/var/log/auth.log`
(the stock agent already monitors it) — that's what feeds the SSH
brute-force rules 100105/100106.

## Verify enrollment (manager side)

```bash
# Path B install:
/var/ossec/bin/agent_control -l
# Docker install:
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
```

Expected output — both lab agents listed as **Active**:

```
ID: 001, Name: dell-g15-win,  IP: 192.168.1.50, Active
ID: 002, Name: dell-g15-kali, IP: 192.168.1.50, Active
```

The dashboard's Agents page shows the same, plus last-seen timestamps.

## Troubleshooting the three failures you'll actually meet

| Symptom | Likely cause | Fix |
|---|---|---|
| Agent stuck on "Never connected" | Manager IP wrong, or port 1514 blocked | From the agent: `Test-NetConnection MANAGER_IP -Port 1514` (Windows) / `nc -vz MANAGER_IP 1514` (Linux). Open the firewall per `wazuh-server-install.md`. |
| `agent-auth` says "Unable to connect" | Port 1515 blocked, or authd not running | Check 1515 the same way; on the manager, confirm the `wazuh-authd` daemon is up. |
| Duplicate agent name / ID conflict after a reinstall | Old registration still on the manager | Dashboard → Agents → delete the stale agent, re-run enrollment. Each reinstall needs a fresh key — keys are per-agent identity, not per-machine. |

## Notes

- **Never share one agent key between machines.** Every endpoint gets its
  own ID and key; that's what makes "which host did this?" answerable.
- Enrollment traffic (1515) is only needed at install/reinstall time. Event
  traffic (1514) is the permanent flow.
- If the manager's IP changes (new router, new VM), agents must be pointed
  at the new address in their `ossec.conf` (`<server><address>`) and
  restarted — plan for a static LAN IP or a Tailscale address from day one.
