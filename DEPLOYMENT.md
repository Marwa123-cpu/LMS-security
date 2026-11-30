# Deploying SafeLearn on a locally hosted Ubuntu VM

## Quick way (recommended)
After installing Ubuntu Server in the VM and copying the project folder into it, run ONE command
from inside the project folder:

    sudo bash deploy/setup-server.sh

It does steps 2-10 below automatically and prints what to screenshot.
The steps below explain what the script does (for the report and the discussion).

This follows proposal section 4 (deployment) and 5.4 (network and hosting machine).
Take a screenshot after each step marked 📸, for the report.

## 1. Create the virtual machine
1. Install **VirtualBox** and download **Ubuntu Server 24.04 LTS**.
2. New VM: 2 CPUs, 2 GB RAM, 20 GB disk. Network: **Bridged Adapter** (so other devices on your network can open the site).
3. During installation: choose a **strong password**, and tick **Install OpenSSH server**.

## 2. Update the system (proposal 5.4 "Updates")
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades      # automatic security updates
```
📸 screenshot of the upgrade finishing.

## 3. Create a normal user for the app (proposal 5.4 "Run app as normal user")
```bash
sudo adduser --disabled-password --gecos "" safelearn
```
The website runs as `safelearn`, **not as root**.

## 4. Install Node.js and copy the project
```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
sudo -u safelearn mkdir -p /home/safelearn/secrets
# copy the project folder to /home/safelearn/safelearn (e.g. with scp or git clone)
sudo chown -R safelearn:safelearn /home/safelearn
cd /home/safelearn/safelearn
sudo -u safelearn npm install --omit=dev
sudo -u safelearn npm audit                          # 📸 proposal 5.2 "Check libraries"
```
Copy the Firebase key file to `/home/safelearn/secrets/firebase-key.json`, then lock it down:
```bash
sudo chmod 600 /home/safelearn/secrets/firebase-key.json
```
Create `.env` from `.env.example` with **TRUST_PROXY=1** and `DB_MODE=firestore`, then:
```bash
sudo chmod 600 /home/safelearn/safelearn/.env
sudo -u safelearn node scripts/seed.js --admin        # first Admin account
```

## 5. Run SafeLearn as a service
```bash
sudo cp deploy/safelearn.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now safelearn
systemctl status safelearn                            # 📸 shows "active (running)" and User=safelearn
```

## 6. HTTPS certificate
For a local VM, use a self-signed certificate:
```bash
sudo mkdir -p /etc/ssl/safelearn
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/ssl/safelearn/safelearn.key -out /etc/ssl/safelearn/safelearn.crt \
  -subj "/CN=safelearn.local"
sudo chmod 600 /etc/ssl/safelearn/safelearn.key
```
(If the site later gets a real domain name, use Let's Encrypt: `sudo apt install certbot python3-certbot-nginx`.)

## 7. Nginx + ModSecurity WAF with the OWASP Core Rule Set
```bash
sudo apt install -y nginx libnginx-mod-http-modsecurity modsecurity-crs
sudo mkdir -p /etc/nginx/modsec
sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/nginx/modsec/modsecurity.conf
sudo cp /etc/modsecurity/unicode.mapping /etc/nginx/modsec/
# Switch the WAF from "only detect" to "BLOCK":
sudo sed -i 's/^SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsec/modsecurity.conf
sudo cp deploy/modsecurity-main.conf /etc/nginx/modsec/main.conf

sudo cp deploy/nginx-safelearn.conf /etc/nginx/sites-available/safelearn
sudo ln -s /etc/nginx/sites-available/safelearn /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl reload nginx          # 📸
```
**Test the WAF** (from another computer, replace VM_IP):
```bash
curl -k "https://VM_IP/?q=<script>alert(1)</script>"   # expected: 403 Forbidden
curl -k "https://VM_IP/?id=1' OR '1'='1"              # expected: 403 Forbidden
sudo tail /var/log/modsec_audit.log                     # 📸 the blocked attacks
```

## 8. Firewall (UFW)
```bash
sudo bash deploy/ufw-setup.sh                          # 📸 "ufw status verbose"
```
**Test it** from another computer: `nmap VM_IP` should show only ports **22, 80, 443**. Port 3000 must be closed. 📸

## 9. Secure SSH and accounts (proposal 5.4 "Strong server passwords")
In `/etc/ssh/sshd_config` set:
```
PermitRootLogin no
MaxAuthTries 3
```
Then `sudo systemctl restart ssh`. Check there are no unused accounts: `cut -d: -f1,7 /etc/passwd | grep -v nologin`.

## 10. Nightly encrypted backups (proposal 5.3)
```bash
sudo -u safelearn crontab -e
# add this line (every night at 02:00):
0 2 * * * cd /home/safelearn/safelearn && /usr/bin/node scripts/backup.js >> logs/backup.log 2>&1
```
Copy the files in `backups/` to a safe place (e.g. an encrypted USB drive).

## 11. Check everything
- Open `https://VM_IP` → the login page appears (accept the self-signed certificate warning).
- `sudo journalctl -u safelearn -f` → live app logs.
- `tail -f /home/safelearn/safelearn/logs/security.log` → security log.
- Run `npm run test:security` on the VM (as the safelearn user) → 📸 the results table.
