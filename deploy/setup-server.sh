#!/usr/bin/env bash
# ======================================================================
# setup-server.sh - builds the whole SafeLearn server on Ubuntu Server
# (proposal section 4 "Deployment" and 5.4 "Network and hosting machine")
#
# HOW TO RUN (inside the Ubuntu VM, from the project folder):
#     cd ~/safeee
#     sudo bash deploy/setup-server.sh
#
# What it does, step by step:
#   1. Updates Ubuntu + turns on automatic security updates      (5.4 Updates)
#   2. Installs Node.js, Nginx, ModSecurity, OWASP CRS, UFW
#   3. Creates a NORMAL user "safelearn" to run the website      (5.4 Run app as normal user)
#   4. Copies the project, installs libraries, protects secrets  (5.2 Secrets)
#   5. Runs SafeLearn as a system service (starts on boot)
#   6. Creates an HTTPS certificate                              (5.1 HTTPS)
#   7. Sets up Nginx + ModSecurity WAF with OWASP rules          (5.4 WAF)
#   8. Turns on the UFW firewall                                  (5.4 Firewall)
#   9. Hardens SSH (no root login, max 3 tries)                  (5.4 Strong server passwords)
#  10. Schedules a nightly encrypted backup                       (5.3 Backups)
# Every step prints what it is doing. Take screenshots for the report.
# ======================================================================
set -euo pipefail

APP_USER=safelearn
APP_DIR=/home/$APP_USER/safelearn
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"     # the project folder this script is in

step() { echo; echo "=================================================="; echo ">>> $1"; echo "=================================================="; }
fail() { echo; echo "ERROR: $1"; exit 1; }

# ---------- checks ----------
[ "$(id -u)" -eq 0 ] || fail "Run it with sudo:   sudo bash deploy/setup-server.sh"
grep -qi ubuntu /etc/os-release || fail "This script is for Ubuntu Server."
[ -f "$SRC_DIR/server.js" ] || fail "Run it from inside the project folder (the one with server.js)."
[ -f "$SRC_DIR/.env" ] || fail "The .env file is missing in $SRC_DIR (copy the whole safeee folder)."

# ---------------------------------------------------------------------
step "1/10  Updating Ubuntu and turning on automatic security updates"
# ---------------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y upgrade
apt-get install -y unattended-upgrades curl ca-certificates gnupg unzip openssl
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
echo "Automatic security updates: ON"

# ---------------------------------------------------------------------
step "2/10  Installing Node.js 22, Nginx, ModSecurity WAF, OWASP CRS and UFW"
# ---------------------------------------------------------------------
if ! command -v node >/dev/null || [ "$(node -v | cut -c2- | cut -d. -f1)" -lt 20 ]; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
fi
echo "Node.js $(node -v)"
apt-get install -y nginx libnginx-mod-http-modsecurity modsecurity-crs ufw \
  || fail "Could not install Nginx/ModSecurity. Run: sudo add-apt-repository universe  then run this script again."

# ---------------------------------------------------------------------
step "3/10  Creating the normal user '$APP_USER' (the website will NOT run as root)"
# ---------------------------------------------------------------------
if ! id "$APP_USER" >/dev/null 2>&1; then
  adduser --disabled-password --gecos "" "$APP_USER"       # no password: nobody can log in as this user
fi
id "$APP_USER"

# ---------------------------------------------------------------------
step "4/10  Copying SafeLearn to $APP_DIR and installing libraries"
# ---------------------------------------------------------------------
systemctl stop safelearn 2>/dev/null || true
mkdir -p "$APP_DIR"
( cd "$SRC_DIR" && tar --exclude=./node_modules --exclude=./data -cf - . ) | ( cd "$APP_DIR" && tar -xf - )
mkdir -p "$APP_DIR"/{sandbox,storage,logs,backups}
# Behind Nginx: use the real visitor IP for logs and rate limiting
if grep -q '^TRUST_PROXY=' "$APP_DIR/.env"; then
  sed -i 's/^TRUST_PROXY=.*/TRUST_PROXY=1/' "$APP_DIR/.env"
else
  echo 'TRUST_PROXY=1' >> "$APP_DIR/.env"
fi
chown -R "$APP_USER:$APP_USER" "/home/$APP_USER"
# SECURITY: secrets readable ONLY by the safelearn user
chmod 600 "$APP_DIR/.env"
find "$APP_DIR/firebase" -name '*adminsdk*.json' -exec chmod 600 {} \; 2>/dev/null || true
chmod 700 "$APP_DIR"/{sandbox,storage,logs,backups}
sudo -u "$APP_USER" -H bash -c "cd '$APP_DIR' && npm install --omit=dev --no-fund"
echo
echo "---- npm audit (screenshot this for 'Check libraries' 5.2) ----"
sudo -u "$APP_USER" -H bash -c "cd '$APP_DIR' && npm audit --omit=dev" || true

# ---------------------------------------------------------------------
step "5/10  Running SafeLearn as a service (user: $APP_USER)"
# ---------------------------------------------------------------------
cp "$APP_DIR/deploy/safelearn.service" /etc/systemd/system/safelearn.service
systemctl daemon-reload
systemctl enable --now safelearn
sleep 3
systemctl --no-pager status safelearn | head -12 || true
curl -fsS -o /dev/null http://127.0.0.1:3000/ && echo "SafeLearn answers on 127.0.0.1:3000 (only inside the server)" \
  || echo "WARNING: SafeLearn is not answering yet. Check:  sudo journalctl -u safelearn -n 50"

# ---------------------------------------------------------------------
step "6/10  Creating the HTTPS certificate (self-signed, valid 1 year)"
# ---------------------------------------------------------------------
mkdir -p /etc/ssl/safelearn
if [ ! -f /etc/ssl/safelearn/safelearn.crt ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout /etc/ssl/safelearn/safelearn.key -out /etc/ssl/safelearn/safelearn.crt \
    -subj "/CN=safelearn.local"
fi
chmod 600 /etc/ssl/safelearn/safelearn.key

# ---------------------------------------------------------------------
step "7/10  Nginx + ModSecurity WAF with the OWASP Core Rule Set (BLOCKING mode)"
# ---------------------------------------------------------------------
mkdir -p /etc/nginx/modsec /var/cache/modsecurity
cat > /etc/nginx/modsec/modsecurity.conf <<'EOF'
# ModSecurity main settings for SafeLearn
# On = BLOCK attacks (not only detect them)
SecRuleEngine On
SecRequestBodyAccess On
# 12.5 MB (uploads are max 10 MB)
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecTmpDir /tmp/
SecDataDir /var/cache/modsecurity
SecArgumentSeparator &
SecCookieFormat 0
SecStatusEngine Off
# Log every blocked attack (evidence for the report: 5.6 "WAF logs blocked attacks")
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
SecAuditLog /var/log/nginx/modsec_audit.log
EOF
# Find where Ubuntu put the OWASP Core Rule Set
CRS_SETUP=""
for f in /etc/modsecurity/crs/crs-setup.conf /usr/share/modsecurity-crs/crs-setup.conf /etc/modsecurity/crs-setup.conf; do
  [ -f "$f" ] && CRS_SETUP="$f" && break
done
if [ -z "$CRS_SETUP" ] && [ -f /usr/share/modsecurity-crs/crs-setup.conf.example ]; then
  cp /usr/share/modsecurity-crs/crs-setup.conf.example /etc/nginx/modsec/crs-setup.conf
  CRS_SETUP=/etc/nginx/modsec/crs-setup.conf
fi
[ -n "$CRS_SETUP" ] || fail "OWASP CRS setup file not found."
CRS_RULES=/usr/share/modsecurity-crs/rules
[ -d "$CRS_RULES" ] || fail "OWASP CRS rules folder not found."
cat > /etc/nginx/modsec/main.conf <<EOF
Include /etc/nginx/modsec/modsecurity.conf
Include $CRS_SETUP
Include $CRS_RULES/*.conf
EOF
cp "$APP_DIR/deploy/nginx-safelearn.conf" /etc/nginx/sites-available/safelearn
ln -sf /etc/nginx/sites-available/safelearn /etc/nginx/sites-enabled/safelearn
rm -f /etc/nginx/sites-enabled/default
nginx -t || fail "Nginx settings test failed (see the message above)."
systemctl restart nginx
systemctl enable nginx

# ---------------------------------------------------------------------
step "8/10  Turning on the UFW firewall (only 80, 443 and SSH are open)"
# ---------------------------------------------------------------------
bash "$APP_DIR/deploy/ufw-setup.sh"

# ---------------------------------------------------------------------
step "9/10  Hardening SSH: no root login, max 3 password tries"
# ---------------------------------------------------------------------
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-safelearn.conf <<'EOF'
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
EOF
if sshd -t 2>/dev/null; then systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true; fi
echo "Accounts that can log in (check there are no unused ones):"
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print "  - " $1}' /etc/passwd

# ---------------------------------------------------------------------
step "10/10  Nightly encrypted backup at 02:00"
# ---------------------------------------------------------------------
( crontab -u "$APP_USER" -l 2>/dev/null | grep -v 'scripts/backup.js' || true
  echo "0 2 * * * cd $APP_DIR && /usr/bin/node scripts/backup.js >> logs/backup.log 2>&1" ) | crontab -u "$APP_USER" -
sudo -u "$APP_USER" -H bash -c "cd '$APP_DIR' && node scripts/backup.js" || echo "WARNING: first backup failed (check BACKUP_KEY in .env)"

# ---------------------------------------------------------------------
IP=$(hostname -I | awk '{print $1}')
step "DONE - SafeLearn server is ready"
cat <<EOF
Open on your Mac:        https://$IP
                          (click "Advanced" -> "Proceed": the certificate is self-signed)

Evidence for the report (take screenshots):
  sudo ufw status verbose                 -> firewall rules
  systemctl status safelearn              -> runs as user safelearn
  curl -k "https://$IP/?q=<script>alert(1)</script>"     -> 403 = WAF blocked XSS
  curl -k "https://$IP/?id=1%27%20OR%20%271%27=%271"     -> 403 = WAF blocked SQL injection
  sudo tail -n 30 /var/log/nginx/modsec_audit.log        -> WAF log of the blocked attacks
  curl -I http://$IP                      -> 301 redirect to HTTPS
  From your Mac:  nmap $IP                -> only 22, 80, 443 open

Logs:   sudo journalctl -u safelearn -f
        sudo tail -f $APP_DIR/logs/security.log
EOF
