#!/usr/bin/env bash
# ------------------------------------------------------------
# ufw-setup.sh - network firewall for the SafeLearn VM (proposal 5.4)
# Block ALL incoming traffic except the website ports (80, 443)
# and SSH for the administrator.
#
# Run on the Ubuntu VM:   sudo bash deploy/ufw-setup.sh
# ------------------------------------------------------------
set -e

ufw --force reset                 # start from a clean set of rules
ufw default deny incoming         # block everything coming in...
ufw default allow outgoing        # ...the server may still reach Firebase and updates

ufw allow 80/tcp comment 'HTTP (redirects to HTTPS)'
ufw allow 443/tcp comment 'HTTPS - SafeLearn website'
ufw limit 22/tcp comment 'SSH for the admin (limited against password guessing)'

# Port 3000 (Node.js) is NOT opened: Node only listens on 127.0.0.1,
# so visitors must go through Nginx + ModSecurity (the WAF).

ufw logging on
ufw --force enable
ufw status verbose
