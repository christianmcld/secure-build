# Securify: DigitalOcean Blueprint — secure app hosting

DigitalOcean-specific gate. Layers A (Secrets), C (Endpoints), H (Supply chain) in SKILL.md apply on top — this file does not repeat them. The anti-pattern this corrects: the original commandshift deploy.sh — `scp` as root to a Droplet serving plain HTTP on a bare IP.

## Path 1: App Platform (default — prefer this)

- Deploy from GitHub; auto-deploy on merge to the production branch ONLY. No manual upload path exists or gets created.
- Env vars in the dashboard or app spec with `type: SECRET` (encrypted at rest). Never in the repo (the CommandShift repo carried a live ANTHROPIC_API_KEY and ADMIN_PASSWORD=admin in git history — Layer A gate).
- TLS is managed: certificates auto-provisioned and auto-renewed on the app domain. Zero certbot, zero expiry incidents.
- Health check on a route that proves the app booted with its secrets — combined with fail-closed boot (code-patterns #1), a missing secret becomes a failed deploy, not a silently broken app.
- Alerts on DEPLOYMENT_FAILED and DOMAIN_FAILED, delivered somewhere a human reads.
- Why it is the default for giftable builds: no Droplet, no sshd, no UFW, no fail2ban, no systemd, no patching — the platform absorbs the entire Path 2 hardening list below. Every requirement deleted is a gate the recipient cannot fail.

## Path 2: Droplet (when you need a box)

Hard requirements. Each is a blocker.

- Non-root deploy user, SSH keys only. In `/etc/ssh/sshd_config`: `PasswordAuthentication no`, `PermitRootLogin no`; then `systemctl restart ssh`. Fresh Droplets see SSH brute-force within minutes of boot.

```bash
adduser deploy
rsync --archive --chown=deploy:deploy ~/.ssh /home/deploy
```

- UFW default-deny, 22/80/443 only:

```bash
ufw default deny incoming && ufw allow 22/tcp && ufw allow 80/tcp && ufw allow 443/tcp && ufw enable
```

- fail2ban on sshd: `apt install fail2ban` (sshd jail on by default; verify with `fail2ban-client status sshd`).
- Reverse proxy in front of Node — Caddy (auto-TLS, two-line Caddyfile) or nginx + certbot. The app binds `127.0.0.1` only, never `0.0.0.0`. No plain-HTTP bare-IP serving (the original deploy.sh shipped JWTs in cleartext over http://164.92.82.158).
- systemd unit hardening — copy-paste:

```ini
[Service]
User=deploy
WorkingDirectory=/opt/app
EnvironmentFile=/opt/app/.env
ExecStart=/usr/bin/node server.js
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
```

- `.env` owned by the deploy user, `chmod 600`. Never in git (Layer A; CommandShift's was tracked from the initial commit).
- unattended-upgrades enabled: `apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades` (an unpatched sshd is the whole attack surface — regreSSHion, CVE-2024-6387).
- DO Cloud Firewall attached to the Droplet with the same 22/80/443 rules — survives a UFW mistake and covers the pre-boot window.
- Weekly snapshots or DO Backups enabled AND one restore actually tested. Untested backups are absent backups (Layer H).
- Deploy via CI, or at minimum a non-root rsync script. Replacement for the root-scp pattern:

```bash
#!/bin/bash
set -euo pipefail
SERVER="deploy@<ip>"
rsync -az --delete --exclude='.env' --exclude='node_modules' ./ "$SERVER:/opt/app/"
ssh "$SERVER" 'cd /opt/app && npm ci --omit=dev && sudo systemctl restart app'
ssh "$SERVER" 'systemctl is-active app'
```

  Sudoers, restart only: `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app`.

## App-level requirements (both paths)

Pointers into SKILL.md — implement there, verify here.

- Fail-closed boot on every required secret (code-patterns #1). CommandShift's ENCRYPTION_KEY auto-generated when unset — silent data loss on restart. Boot must exit(1).
- helmet WITH CSP enabled. The CommandShift audit found CSP disabled — helmet minus CSP is a checkbox, not a control. Define a real policy; no `unsafe-inline` script-src — use a per-request nonce (code-patterns §10 uses the same policy on the Vercel side).
- CORS allowlist from ALLOWED_ORIGINS env. Never `*` alongside credentials.
- Tiered rate limits, enforced (Layer C): auth strictest → AI → forms → global. Computed-but-never-enforced does not count (audit: per-IP audit limit calculated, never applied).
- Parameterized SQL everywhere (prepared statements).
- No JWT in query strings (audit: SSE routes passed `?token=` — lands in proxy logs, access logs, browser history). SSE/WebSockets authenticate with a short-lived signed ticket fetched over an authenticated POST, or a cookie.

## Gate (DigitalOcean)

Run before go-live and after every infra change. Each line is a blocker.

```bash
# 1. Root login must FAIL
ssh -o BatchMode=yes -o ConnectTimeout=5 root@<ip> true && echo "BLOCKER: root login accepted"
# 2. Port scan shows only 22/80/443
nmap -Pn -p- --min-rate 1000 <ip>   # FULL range: bare nmap scans only the top-1000 and misses 3001/5432/8080
                                    # any other open port = BLOCKER. With the DO Cloud Firewall set
                                    # correctly the result is identical whatever the host listens on.
# 3. HTTP redirects to HTTPS
curl -sI http://<domain> | grep -qi '^location: https://' || echo "BLOCKER: no https redirect"
# 4. .env perms and owner (must print: 600 deploy)
ssh deploy@<ip> 'stat -c "%a %U" /opt/app/.env'
# 5. systemd hardening flags present (all must show yes/full/true)
ssh deploy@<ip> 'systemctl show app -p NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp'
# 6. App port unreachable externally
curl -s --max-time 5 http://<ip>:3000 && echo "BLOCKER: app port exposed"
```

- 7. Backup restore tested — date of last successful test restore: ______ (blank = BLOCKER).
- Path 1 (App Platform): 1, 4, 5, 6 pass by construction; run 2, 3, and 7 (restore = the data store).
