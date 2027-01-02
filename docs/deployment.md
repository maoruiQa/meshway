# Meshway Deployment Guide

This guide targets a Debian 12/13 x86-64 VPS. systemd manages the control service and relay. Client and exit devices connect only when a user starts them. The current example endpoint is `https://de.ikunhome.dpdns.org:9443`; replace it with your domain and port.

## 1. Prepare the server

- Debian x86-64 with sudo/root access; 1 vCPU, 1 GB RAM, and 10 GB disk are a practical minimum.
- A DNS A record pointing to the VPS public address. Any AAAA record must also route correctly to the VPS.
- Permit TCP `9443` and TCP/UDP `51901` in both the provider firewall and host firewall. For HTTP-01 certificate issuance, also permit TCP `80`; DNS-01 does not need port 80.
- Check that these ports are not used by another service. The installer will not stop or rewrite unrelated services and cannot edit your provider firewall.
- Keep an encrypted backup of `/var/lib/meshway`, which contains account and device state.

Check DNS from an administration computer:

```powershell
Resolve-DnsName de.ikunhome.dpdns.org
```

## 2. Deploy from a GitHub release

Run on the VPS. The script downloads the selected release's Linux services and Windows exit assets, verifies `SHA256SUMS.txt`, installs required Debian packages, and configures TLS:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
git clone --branch v0.1.5-preview --depth 1 https://github.com/maoruiQa/meshway.git
cd meshway
sudo bash deploy/deploy.sh
```

Choose a TLS method from the interactive menu:

- `existing`: a certificate for this domain is already installed.
- `http-01`: automatic issuance and renewal; DNS must point to the VPS and TCP 80 must be reachable and free.
- `dns-cloudflare`: automatic issuance and renewal using a Cloudflare API token. Store the token in a root-readable server file, never in shell history or Git.
- `dns-manual`: manually add a DNS TXT record; renewal must also be done manually before expiry.
- `auto`: reuse a valid certificate or try HTTP-01.

Noninteractive example with an existing certificate:

```bash
sudo bash deploy/deploy.sh --non-interactive \
  --domain de.ikunhome.dpdns.org --web-port 9443 --ssl-method existing \
  --cert-file /etc/letsencrypt/live/de.ikunhome.dpdns.org/fullchain.pem \
  --key-file /etc/letsencrypt/live/de.ikunhome.dpdns.org/privkey.pem
```

## 3. Verify services and sign in

```bash
sudo systemctl --no-pager --full status meshway-relay meshway-control meshway-web
sudo journalctl -u meshway-relay -u meshway-control -u meshway-web -n 100 --no-pager
curl --fail https://de.ikunhome.dpdns.org:9443/api/v1/health
```

Open `https://de.ikunhome.dpdns.org:9443`. The initial username is `admin`; a random temporary password is stored only on the VPS in `/etc/meshway/bootstrap.env` with mode `0600`. Read it as root, sign in, and immediately set a new 12-128 character password:

```bash
sudo cat /etc/meshway/bootstrap.env
```

Do not share or commit that file, its password, or TLS private keys. Configure registration in the admin portal; invitation-only is recommended before creating limited-use, expiring invitations.

## 4. Exit devices and user clients

1. In the admin portal, choose whether newly enrolled exits require approval (enabled by default).
2. An exit owner signs in with their own account and downloads the Windows PowerShell or Linux script from the exit-device section. Do not share its short-lived, one-use enrollment credential. On Linux run `bash meshway-exit-linux.sh`. On Windows run `Set-ExecutionPolicy -Scope Process Bypass`, then `./meshway-exit-windows.ps1`. Confirm the prompt and keep the process running; press `Ctrl+C` to stop it. Exit devices need no public IP, inbound port forwarding, or startup service.
3. If approval is enabled, approve the device in the exit-device section. Clients can use it once it is online.
4. Windows: extract `Meshway-Windows-x64.zip` from Releases and run `Meshway.Desktop.exe` as administrator. Android: install `meshway-android-debug.apk` (preview/debug build). Linux: use the `meshway-linux-amd64` CLI from Releases. Sign in with the server URL, username, and password, then select an online exit and connect. The default is a full-tunnel route. Android asks for system VPN permission on first use.
5. Disconnect to restore local routes and DNS. Stopping the exit script takes that exit offline. Clients do not auto-connect at boot.

## 5. Upgrade, backup, and troubleshooting

Back up state before upgrading. The installer preserves the existing account database and passwords:

```bash
sudo systemctl stop meshway-control meshway-relay meshway-web
sudo tar -C /var/lib -czf "/root/meshway-state-$(date +%F-%H%M%S).tar.gz" meshway
sudo systemctl start meshway-relay meshway-control meshway-web
```

Common checks:

```bash
sudo ss -lntup | grep -E ':(80|9443|51901)\b'
sudo systemctl restart meshway-relay meshway-control meshway-web
sudo journalctl -u meshway-relay -u meshway-control -u meshway-web -f
```

For browser 403/502 errors, check the HTTPS port, certificate hostname, and `meshway-web`/`meshway-control` status. If an exit cannot come online, check TCP and UDP `51901` in both firewalls and verify the device clock. For a truncated Windows download, compare its SHA-256 with the release asset; reverse proxies must disable response buffering. Do not bypass certificate errors by disabling TLS verification.

See the root README for administrator recovery and build/test instructions. The project is licensed under GPL-3.0-only.
