# Wazuh server install — single-node (manager + indexer + dashboard)

Two supported paths. **Path A (Docker)** is the recommended one for this lab:
it runs happily inside a Linux VM on the Dell G15 (or any spare Linux box),
upgrades are a `git pull`, and uninstalling is deleting one folder.
**Path B (all-in-one installer)** installs the same three components directly
on a Linux host. Pick one; the agents and rules don't care which you chose.

> Sizing for a home lab: 4 vCPU / 8 GB RAM / 60 GB disk is comfortable for
> 2–5 agents. The indexer is the hungry part — don't go below 4 GB RAM.

Versions below pin **Wazuh 4.9**. Bump the version string when you upgrade;
manager and agents should stay on the same minor version.

---

## Path A — Docker single-node (recommended)

Host: any 64-bit Linux with Docker Engine + Compose plugin (Ubuntu 24.04 VM
on the Dell works well).

```bash
# 1. Host tuning the indexer requires (do this on the Docker HOST)
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf

# 2. Get the official single-node deployment
git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.2
cd wazuh-docker/single-node

# 3. Generate the self-signed certificates for the indexer/dashboard
docker compose -f generate-indexer-certs.yml run --rm generator

# 4. Start the stack (manager, indexer, dashboard)
docker compose up -d

# 5. Watch it come up, then set your own admin password
docker compose ps
docker compose exec wazuh.manager /var/ossec/bin/wazuh-passwords-tool -u admin -p 'YourNewPassword1!'
```

Dashboard: `https://<host-ip>:443` — log in as `admin` with the password you
just set (the initial generated password is shown by
`docker compose exec wazuh.dashboard cat /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`
only before you change it — simpler to just set your own as above).

Install the lab's custom rules into the Docker manager:

```bash
docker compose cp ../../rules/local_rules.xml   wazuh.manager:/var/ossec/etc/rules/local_rules.xml
docker compose cp ../../rules/local_decoder.xml wazuh.manager:/var/ossec/etc/decoders/local_decoder.xml
docker compose restart wazuh.manager
```

(The paths assume you cloned this repo next to `wazuh-docker/`; adjust to
wherever `home-soc-lab/` lives.)

`deploy/install-wazuh-docker.sh` in this repo automates steps 1–4 with
sanity checks.

---

## Path B — all-in-one installer (bare metal / plain VM)

Host: fresh Ubuntu 22.04/24.04, RHEL 9, or Amazon Linux 2, x86_64.

```bash
# 1. Download and run the official assisted installer (installs indexer,
#    manager and dashboard on this one host)
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash wazuh-install.sh -a

# 2. At the end it prints the admin password — or retrieve it any time:
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

Dashboard: `https://<host-ip>` — log in as `admin`.

Install the lab's custom rules:

```bash
sudo cp rules/local_rules.xml   /var/ossec/etc/rules/local_rules.xml
sudo cp rules/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/decoders/local_decoder.xml
sudo systemctl restart wazuh-manager
```

---

## Verify the server before enrolling any agent

1. Dashboard loads and shows the manager as healthy (Server management →
   Status).
2. Test the custom rules with sample events before trusting them:

```bash
# Path B (on the manager). Path A: docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
sudo /var/ossec/bin/wazuh-logtest
# Paste a Sysmon Event 1 line with a vssadmin "Delete Shadows" command line;
# it should match rule 100101. Ctrl-D to exit.
```

3. Note the manager's LAN IP — every agent needs it
   (`WAZUH_MANAGER` in the enrollment steps). If the Dell is dual-homed on
   Tailscale, the LAN IP is the safer choice for agents on the same network;
   the Tailscale IP (100.x.x.x) also works and is reachable from anywhere.

## Ports the manager listens on

| Port | Purpose |
|---|---|
| 1514/TCP | Agent → manager event traffic |
| 1515/TCP | Agent enrollment (authd) |
| 443/TCP | Dashboard (Docker path maps host 443) |
| 55000/TCP | Wazuh API (dashboard uses it internally) |

Open 1514/1515 on the host firewall for your LAN only:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 1514 proto tcp
sudo ufw allow from 192.168.1.0/24 to any port 1515 proto tcp
```
