# CyberShield Analytics — Full Setup Runbook
## Complete deployment guide built from production setup on Hostinger VPS

---

## Environment Reference

| Component | Value |
|-----------|-------|
| VPS Provider | Hostinger |
| VPS OS | Ubuntu 24.04.4 LTS |
| VPS IP | 72.61.6.195 |
| Domain | sarge.cloud |
| n8n URL | https://n8n.sarge.cloud |
| Wazuh Version | 4.7.5 (held — do not auto-upgrade) |
| Kernel | 6.8.0-111 |
| OpenSSH | 9.6p1 |
| Docker Stack | Traefik v3.6.2 + n8n |
| WireGuard VPS | 10.10.0.1 |
| Windows Endpoint | 3CH3LON-PC / 192.168.50.159 / 10.10.0.2 (via WireGuard) |
| WinRM Port | 5986 (HTTPS) |
| Service Account | svc_cybershield (local admin on Windows) |
| Python venv | /opt/cybershield-env |

---

## PART 1: VPS Preparation

```bash
# Update system
apt update && apt upgrade -y

# Install dependencies
apt install -y curl wget gnupg apt-transport-https lsb-release ca-certificates python3-pip python3-venv ufw

# Set hostname
hostnamectl set-hostname wazuh-manager.sarge.cloud

# Configure /etc/hosts
echo "$(hostname -I | awk '{print $1}') wazuh-manager.sarge.cloud wazuh-manager" >> /etc/hosts

# Set timezone
timedatectl set-timezone America/New_York
```

---

## PART 2: Install Wazuh 4.7.5 (All-in-One)

```bash
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
curl -sO https://packages.wazuh.com/4.7/config.yml

cat > config.yml << 'EOF'
nodes:
  indexer:
    - name: node-1
      ip: "<YOUR_VPS_PUBLIC_IP>"
  server:
    - name: wazuh-1
      ip: "<YOUR_VPS_PUBLIC_IP>"
  dashboard:
    - name: dashboard
      ip: "<YOUR_VPS_PUBLIC_IP>"
EOF

bash wazuh-install.sh -a
# Save credentials output — stored in wazuh-install-files.tar
```

**After install:** Dashboard at `https://<VPS_IP>` — change default admin password immediately.

### Hold Wazuh at current version (prevent auto-upgrade breaking the stack)

```bash
apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard wazuh-agent
```

### Verify Wazuh is running

```bash
systemctl status wazuh-manager
systemctl status wazuh-indexer
systemctl status wazuh-dashboard
/var/ossec/bin/agent_control -l
```

---

## PART 3: UFW Firewall

```bash
ufw default deny incoming
ufw default allow outgoing

# SSH — restrict to your office IP
ufw allow from YOUR_OFFICE_IP to any port 22

# Wazuh dashboard HTTPS
ufw allow 443/tcp

# Wazuh agent communication
ufw allow 1514/tcp
ufw allow 1514/udp
ufw allow 1515/tcp

# Wazuh API (local only)
ufw allow from 127.0.0.1 to any port 55000

# WireGuard VPN
ufw allow 51820/udp

ufw enable
ufw status verbose
```

**Note:** UFW was not enabled during initial setup — enable this before going to production.

---

## PART 4: Docker + Traefik + n8n

### Directory structure

```bash
mkdir -p /root/docker
```

### `/root/.env`

```
DOMAIN_NAME=sarge.cloud
SUBDOMAIN=n8n
SSL_EMAIL=your@email.com
GENERIC_TIMEZONE=America/New_York
```

### `/root/docker-compose.yml`

```yaml
version: '3.8'

services:
  traefik:
    image: traefik:v3
    restart: always
    command:
      - "--api.insecure=false"
      - "--providers.docker=true"
      - "--providers.docker.exposedbydefault=false"
      - "--entrypoints.web.address=:80"
      - "--entrypoints.websecure.address=:443"
      - "--certificatesresolvers.letsencrypt.acme.tlschallenge=true"
      - "--certificatesresolvers.letsencrypt.acme.email=${SSL_EMAIL}"
      - "--certificatesresolvers.letsencrypt.acme.storage=/letsencrypt/acme.json"
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - traefik_data:/letsencrypt

  n8n:
    image: n8nio/n8n
    restart: always
    environment:
      - GENERIC_TIMEZONE=${GENERIC_TIMEZONE}
      - N8N_HOST=${SUBDOMAIN}.${DOMAIN_NAME}
      - N8N_PORT=5678
      - N8N_PROTOCOL=https
      - NODE_ENV=production
      - WEBHOOK_URL=https://${SUBDOMAIN}.${DOMAIN_NAME}/
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.n8n.rule=Host(`${SUBDOMAIN}.${DOMAIN_NAME}`)"
      - "traefik.http.routers.n8n.entrypoints=websecure"
      - "traefik.http.routers.n8n.tls.certresolver=letsencrypt"
      - "traefik.http.routers.n8n-http.rule=Host(`${SUBDOMAIN}.${DOMAIN_NAME}`)"
      - "traefik.http.routers.n8n-http.entrypoints=web"
      - "traefik.http.routers.n8n-http.middlewares=redirect-to-https"
      - "traefik.http.middlewares.redirect-to-https.redirectscheme.scheme=https"
    volumes:
      - n8n_data:/home/node/.n8n

volumes:
  traefik_data:
  n8n_data:
```

```bash
cd /root && docker compose up -d
```

### Fix certificate issues (if Traefik serves old/wrong cert)

```bash
# Clear ACME cert store and let Traefik re-issue
echo '{}' > /var/lib/docker/volumes/traefik_data/_data/acme.json
chmod 600 /var/lib/docker/volumes/traefik_data/_data/acme.json
docker compose restart traefik
# Wait 60 seconds, then verify:
openssl s_client -connect n8n.sarge.cloud:443 -servername n8n.sarge.cloud < /dev/null 2>/dev/null | openssl x509 -noout -dates
```

### Reset n8n password (if locked out)

```bash
docker exec -it $(docker ps -q -f name=n8n) n8n user-management:reset
# Follow prompts to create new admin account
```

---

## PART 5: WireGuard VPN (VPS ↔ Windows 11)

### VPS setup

```bash
apt install -y wireguard

# Generate VPS keys
wg genkey | tee /etc/wireguard/privatekey | wg pubkey > /etc/wireguard/publickey
cat /etc/wireguard/publickey   # note this — give it to Windows config

cat > /etc/wireguard/wg0.conf << 'EOF'
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
PrivateKey = <VPS_PRIVATE_KEY>

[Peer]
PublicKey = <WINDOWS_PUBLIC_KEY>
AllowedIPs = 10.10.0.2/32
EOF

systemctl enable --now wg-quick@wg0
wg show
```

**VPS Public Key:** `CjZzuPiuTLbtSH9ZJhFlGhWGckghcqAJAAE932sl5hw=`
**Windows Public Key:** `0c1qF60eM3tzO4kMGjPsC6z6qBJev+vIlVpBID0AETM=`

### Windows 11 setup (PowerShell as Administrator)

1. Install WireGuard from wireguard.com/install
2. Create tunnel with this config:

```ini
[Interface]
PrivateKey = <WINDOWS_PRIVATE_KEY>
Address = 10.10.0.2/24
DNS = 8.8.8.8

[Peer]
PublicKey = CjZzuPiuTLbtSH9ZJhFlGhWGckghcqAJAAE932sl5hw=
Endpoint = 72.61.6.195:51820
AllowedIPs = 10.10.0.1/32
PersistentKeepalive = 25
```

3. Activate tunnel in WireGuard app
4. Verify from VPS: `wg show` — should show latest handshake
5. Allow ICMP through Windows Firewall to test ping:

```powershell
New-NetFirewallRule -DisplayName "Allow ICMPv4-In" -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow
```

---

## PART 6: WinRM HTTPS on Windows 11

Run all commands as Administrator in PowerShell:

```powershell
# Enable WinRM
Enable-PSRemoting -Force

# Create self-signed cert
$cert = New-SelfSignedCertificate -CertstoreLocation Cert:\LocalMachine\My `
  -DnsName $env:COMPUTERNAME

# Create HTTPS listener
New-Item -Path WSMan:\LocalHost\Listener -Transport HTTPS `
  -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# Allow Basic auth (required for pywinrm)
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true

# Fix UAC token filtering (required for local accounts over WinRM)
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
  -Name "LocalAccountTokenFilterPolicy" -Value 1 -PropertyType DWORD -Force

# Firewall rule — restrict to WireGuard IP only
New-NetFirewallRule -DisplayName "WinRM HTTPS CyberShield" -Direction Inbound `
  -LocalPort 5986 -Protocol TCP -Action Allow -RemoteAddress 10.10.0.1

# Create service account
net user svc_cybershield <STRONG_PASSWORD> /add
net localgroup Administrators svc_cybershield /add

# Restart WinRM
Restart-Service WinRM
```

### Test WinRM from VPS

```bash
source /opt/cybershield-env/bin/activate

python3 -I << 'EOF'
import winrm
s = winrm.Session(
    'https://10.10.0.2:5986/wsman',
    auth=('svc_cybershield', 'YOUR_PASSWORD'),
    transport='basic',
    server_cert_validation='ignore'
)
r = s.run_ps('hostname; whoami; (Get-Service WazuhSvc).Status')
print(r.std_out.decode())
EOF
```

Expected output:
```
3ch3lon-PC
3ch3lon-pc\svc_cybershield
Running
```

### Install pywinrm

```bash
apt install -y python3-pip python3-venv
python3 -m venv /opt/cybershield-env
source /opt/cybershield-env/bin/activate
pip install pywinrm
```

---

## PART 7: Wazuh Agent on Windows 11

```powershell
# Download agent (replace IP with your VPS IP)
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi" `
  -OutFile "C:\Temp\wazuh-agent.msi"

# Install
Start-Process msiexec.exe -ArgumentList `
  "/i C:\Temp\wazuh-agent.msi /q WAZUH_MANAGER=72.61.6.195 WAZUH_AGENT_NAME=WIN11-ENDPOINT-01" -Wait

# Start service
Start-Service WazuhSvc
Set-Service WazuhSvc -StartupType Automatic

# Verify
Get-Service WazuhSvc | Select Name, Status
```

---

## PART 8: Sysmon

```powershell
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "C:\Temp\Sysmon.zip"
Expand-Archive "C:\Temp\Sysmon.zip" -DestinationPath "C:\Tools\Sysmon"

# Download SwiftOnSecurity config
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" `
  -OutFile "C:\Tools\Sysmon\sysmon-config.xml"

C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmon-config.xml

Get-Service Sysmon64 | Select Status
```

---

## PART 9: Windows Audit Policy

```powershell
# Account Logon
AuditPol /set /subcategory:"Credential Validation" /success:enable /failure:enable
AuditPol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable

# Account Management
AuditPol /set /subcategory:"User Account Management" /success:enable /failure:enable
AuditPol /set /subcategory:"Security Group Management" /success:enable /failure:enable

# Logon/Logoff
AuditPol /set /subcategory:"Logon" /success:enable /failure:enable
AuditPol /set /subcategory:"Logoff" /success:enable /failure:enable
AuditPol /set /subcategory:"Special Logon" /success:enable /failure:enable
AuditPol /set /subcategory:"Account Lockout" /success:enable /failure:enable

# Object Access
AuditPol /set /subcategory:"File System" /success:enable /failure:enable
AuditPol /set /subcategory:"Removable Storage" /success:enable /failure:enable

# Policy Change
AuditPol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable

# Privilege Use
AuditPol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable

# Process Tracking
AuditPol /set /subcategory:"Process Creation" /success:enable
```

---

## PART 10: PowerShell Script Block Logging

```powershell
$regPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"

# Module logging
$modulePath = "$regPath\ModuleLogging"
New-Item -Path $modulePath -Force
Set-ItemProperty -Path $modulePath -Name "EnableModuleLogging" -Value 1
New-Item -Path "$modulePath\ModuleNames" -Force
Set-ItemProperty -Path "$modulePath\ModuleNames" -Name "*" -Value "*"

# Script block logging
$scriptBlockPath = "$regPath\ScriptBlockLogging"
New-Item -Path $scriptBlockPath -Force
Set-ItemProperty -Path $scriptBlockPath -Name "EnableScriptBlockLogging" -Value 1
Set-ItemProperty -Path $scriptBlockPath -Name "EnableScriptBlockInvocationLogging" -Value 1

# Transcription
$transcriptionPath = "$regPath\Transcription"
New-Item -Path $transcriptionPath -Force
Set-ItemProperty -Path $transcriptionPath -Name "EnableTranscripting" -Value 1
Set-ItemProperty -Path $transcriptionPath -Name "OutputDirectory" -Value "C:\PSLogs"
Set-ItemProperty -Path $transcriptionPath -Name "EnableInvocationHeader" -Value 1

New-Item -Path "C:\PSLogs" -ItemType Directory -Force
icacls "C:\PSLogs" /inheritance:d /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F"
```

---

## PART 11: Custom Wazuh Rules

File: `/var/ossec/etc/rules/cybershield_rules.xml`

```xml
<group name="cybershield,">

  <!-- IDGuard: Brute force — T1110.001 -->
  <rule id="100300" level="10" frequency="10" timeframe="300">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>CyberShield IDGuard: Brute force on $(win.eventdata.targetUserName)</description>
    <group>authentication_failure,brute_force,</group>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <!-- IDGuard: Admin group change — T1098 -->
  <rule id="100301" level="12">
    <if_sid>60144</if_sid>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)(domain admins|administrators|enterprise admins)</field>
    <description>CyberShield IDGuard: User added to privileged group $(win.eventdata.targetUserName)</description>
    <group>account_changed,privileged_access,</group>
    <mitre><id>T1098</id></mitre>
  </rule>

  <!-- Ironclad DLP: USB storage — T1052.001 -->
  <rule id="100200" level="10">
    <if_sid>60106</if_sid>
    <field name="win.system.eventID">^2003$</field>
    <description>CyberShield Ironclad: USB mass storage connected on $(win.system.computer)</description>
    <group>dlp,usb,</group>
    <mitre><id>T1052.001</id></mitre>
  </rule>

  <!-- NetWatch: Tor/proxy connection — T1090.003 -->
  <rule id="100400" level="14">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.destinationHostname" type="pcre2">\.onion$|torproject\.org|proxysite\.</field>
    <description>CyberShield NetWatch: Tor/proxy connection from $(win.eventdata.sourceHostname)</description>
    <group>network,tor,exfiltration,</group>
    <mitre><id>T1090.003</id></mitre>
  </rule>

  <!-- Sarge: Critical combined threshold -->
  <rule id="100500" level="15">
    <if_sid>100300,100301,100400</if_sid>
    <description>CyberShield SARGE: Multiple critical events — manual review required</description>
    <group>sarge_escalation,</group>
  </rule>

</group>
```

```bash
# Validate and reload
python3 -c "import xml.etree.ElementTree as ET; ET.parse('/var/ossec/etc/rules/cybershield_rules.xml'); print('XML valid')"
systemctl restart wazuh-manager
systemctl status wazuh-manager
```

---

## PART 12: Vulnerability Detection

In `/var/ossec/etc/ossec.conf`, ensure this block is present and enabled:

```xml
<vulnerability-detector>
  <enabled>yes</enabled>
  <interval>12h</interval>
  <min_full_scan_interval>6h</min_full_scan_interval>
  <run_on_start>yes</run_on_start>

  <provider name="msu">
    <enabled>yes</enabled>
    <update_interval>1h</update_interval>
  </provider>

  <provider name="nvd">
    <enabled>yes</enabled>
    <update_from_year>2010</update_from_year>
    <update_interval>1h</update_interval>
  </provider>
</vulnerability-detector>
```

**Important:** The correct XML tag is `<vulnerability-detector>` NOT `<vulnerability-detection>` — wrong tag causes Wazuh manager to fail to start.

```bash
systemctl restart wazuh-manager
```

---

## PART 13: Ubuntu Security Patching (CVE-2026-31431)

```bash
# Check what's upgradable
apt list --upgradable 2>/dev/null

# Patch OS — kernel, OpenSSH, kmod — but hold Wazuh
apt-get install -y --only-upgrade \
  linux-image-generic linux-headers-generic \
  openssh-server openssh-client \
  kmod

# Reboot to apply kernel
reboot

# After reboot — verify versions
uname -r              # expect 6.8.0-111 or newer
ssh -V                # expect OpenSSH_9.6p1 or newer
dpkg -l wazuh-manager # confirm still at 4.7.5
```

---

## PART 14: n8n Sarge Daily Briefing Workflow

### Node order
1. **Schedule Trigger** — Daily at 08:00
2. **Wazuh Auth** — POST to get JWT token
3. **Code (JavaScript)** — Extract token
4. **Get Alerts** — Query Wazuh agents
5. **Build Payload (Code)** — Format Claude API request
6. **Sarge Briefing** — POST to Claude API
7. **Post to Slack** — Webhook

### Node 2: Wazuh Auth
- Method: POST
- URL: `https://172.18.0.1:55000/security/user/authenticate`
- SSL: disabled (self-signed cert)
- Auth: Basic — username `wazuh-wui`, password from your install

### Node 3: Code (JavaScript) — extract token
```javascript
return [{ json: { token: $input.first().json.data.token } }];
```

### Node 4: Get Alerts
- Method: GET
- URL: `https://172.18.0.1:55000/agents?limit=50`
- Header Parameters:
  - **Name**: `Authorization`
  - **Value** (expression/fx mode — no `=` prefix): `Bearer {{ $node["Code in JavaScript"].json.token }}`
- SSL: disabled

**Common mistake:** Putting the Bearer expression in the Name field instead of Value. Name must be the literal string `Authorization`.

### Node 5: Build Payload (Code — JavaScript)
```javascript
const agents = $node["Get Alerts"].json.data?.affected_items || [];

const agentSummary = agents.map(a =>
  `- ${a.name} (${a.ip || 'N/A'}): Status=${a.status}, OS=${a.os?.name || 'Unknown'}, Last seen=${a.lastKeepAlive || 'N/A'}`
).join('\n');

const today = new Date().toISOString().split('T')[0];

return [{
  json: {
    body: JSON.stringify({
      model: "claude-opus-5",
      max_tokens: 1024,
      messages: [{
        role: "user",
        content: `You are Sarge, CyberShield IT Security Manager. Generate a concise daily briefing for ${today}.\n\nEndpoint Status:\n${agentSummary || 'No agent data available'}\n\nProvide: threat level (GREEN/YELLOW/ORANGE/RED), top 3 priorities, any critical findings.`
      }]
    })
  }
}];
```

### Node 6: Sarge Briefing (Claude API)
- Method: POST
- URL: `https://api.anthropic.com/v1/messages`
- Headers:
  - `x-api-key`: your Anthropic API key
  - `anthropic-version`: `2023-06-01`
  - `content-type`: `application/json`
- Body: toggle ON, type JSON
- Body content (expression): `{{ $json.body }}`

### Node 7: Post to Slack
- Method: POST
- URL: your Slack webhook URL
- Body (JSON):
```json
{"text": "{{ $node['Sarge Briefing'].json.content[0].text }}"}
```

---

## PART 15: Environment Variables

Store in `/root/.env` on VPS:

```bash
WAZUH_MANAGER_IP=172.18.0.1        # Docker bridge IP
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<from_install>
WINRM_SERVICE_ACCOUNT=svc_cybershield
WINRM_SERVICE_ACCOUNT_PASSWORD=<strong_password>
SHODAN_API_KEY=<from_shodan.io>
VIRUSTOTAL_API_KEY=<from_virustotal.com>
OTX_API_KEY=<from_otx.alienvault.com>
HIBP_API_KEY=<from_haveibeenpwned.com - paid>
ANTHROPIC_API_KEY=<from_console.anthropic.com>
NOTIFICATION_WEBHOOK=<slack_webhook_url>
```

---

## PART 16: OSINT API Keys (DarkEye / NetWatch)

| Service | URL | Cost | Key env var |
|---------|-----|------|-------------|
| VirusTotal | virustotal.com | Free (500/day) | `VIRUSTOTAL_API_KEY` |
| AlienVault OTX | otx.alienvault.com | Free | `OTX_API_KEY` |
| Shodan | shodan.io | Free (basic) | `SHODAN_API_KEY` |
| CISA KEV | cisa.gov feed | Free, no key | — |
| URLhaus | urlhaus-api.abuse.ch | Free, no key | — |
| MalwareBazaar | mb-api.abuse.ch | Free, no key | — |
| HIBP | haveibeenpwned.com | ~$3.50/mo | `HIBP_API_KEY` |

---

## Known Issues & Fixes

| Issue | Cause | Fix |
|-------|-------|-----|
| Browser shows "Not Secure" for n8n | Traefik had cert for old domain | Clear acme.json (`echo '{}'`), update `.env` DOMAIN_NAME, restart Traefik |
| Wazuh manager fails to start | Wrong XML tag `<vulnerability-detection>` | Use `<vulnerability-detector>` |
| WinRM 401 Unauthorized | Basic auth disabled OR UAC token filtering | Enable Basic auth + set LocalAccountTokenFilterPolicy=1 |
| pywinrm not found | venv not activated | `source /opt/cybershield-env/bin/activate` |
| n8n /alerts returns 404 | Wazuh Manager API has no /alerts endpoint | Use `/agents?limit=50` — alerts are in OpenSearch on port 9200 |
| n8n Authorization header empty | Bearer expression in wrong field | Name=`Authorization`, Value (fx mode)=`Bearer {{ $node["Code in JavaScript"].json.token }}` |
| Claude API 400 cache_control error | Empty text block sent to API | Ensure agent summary is non-empty; add `|| 'No data'` fallback |
| Code node syntax error | Node set to Python mode with JS code | Switch language dropdown to JavaScript in Code node |

---

## Pending Tasks

- [ ] Fix Get Alerts node Authorization header (see Part 14)
- [ ] Enable UFW on VPS (Part 3 — currently disabled)
- [ ] Add OTX + VirusTotal + CISA KEV keys to n8n environment variables
- [ ] Build DarkEye n8n workflow (OTX + VirusTotal + HIBP)
- [ ] Build CertSentry daily check workflow
- [ ] Build VulnScan weekly report workflow
- [ ] Add AWS read-only credentials for CloudGuard
- [ ] Reconnect WIN11-ENDPOINT-01 Wazuh agent (last seen April 27, 2026)
- [ ] Plan Wazuh upgrade from 4.7.5 → 4.14.5 (test in staging first)
- [ ] Migrate full stack to new VPS (when ready)

---

## Quick Health Check

Run from VPS to verify full stack:

```bash
# Wazuh services
systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager | grep Active

# Docker containers
docker ps --format "table {{.Names}}\t{{.Status}}"

# Agent connected
/var/ossec/bin/agent_control -l

# WireGuard tunnel
wg show

# n8n reachable
curl -s -o /dev/null -w "%{http_code}" https://n8n.sarge.cloud

# TLS cert valid
openssl s_client -connect n8n.sarge.cloud:443 -servername n8n.sarge.cloud < /dev/null 2>/dev/null | openssl x509 -noout -dates
```
