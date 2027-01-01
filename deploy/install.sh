#!/bin/bash
set -euo pipefail
umask 077

root=/opt/meshway
host=de.ikunhome.dpdns.org
[[ $EUID == 0 && $(uname -m) == x86_64 && -f /etc/debian_version ]]
cd "$root"
for command in nginx openssl curl systemctl install ss ip nft; do command -v "$command" >/dev/null; done

cert="/etc/letsencrypt/live/$host/fullchain.pem"
key="/etc/letsencrypt/live/$host/privkey.pem"
openssl x509 -in "$cert" -checkend 86400 -noout
openssl x509 -in "$cert" -checkhost "$host" -noout | grep -F 'does match'
getent ahostsv4 "$host" >/dev/null

if ip route show 10.239.0.0/16 | grep -q .; then
    echo 'The Meshway overlay 10.239.0.0/16 conflicts with an existing route; change the overlay before installation.' >&2
    exit 1
fi

if ss -Hlnpt | grep -E '(^|:)9443[[:space:]]' && ! systemctl is-active --quiet strato-https; then
    echo 'TCP port 9443 is occupied by a service other than the previous Meshway/Strato deployment.' >&2
    exit 1
fi
if ss -Hlnpt | grep -E '(^|:)19444[[:space:]]' && ! systemctl is-active --quiet strato-portal; then
    echo 'TCP port 19444 is occupied by a service other than the previous Meshway/Strato deployment.' >&2
    exit 1
fi
if ss -Hlnup | grep -E '(^|:)51900[[:space:]]'; then
    echo 'UDP port 51900 is occupied; no service was changed.' >&2
    exit 1
fi

for unit in strato-https strato-portal strato-control; do
    if systemctl cat "$unit" >/dev/null 2>&1; then
        systemctl disable --now "$unit"
    fi
done

if ss -Hlnpt | grep -E '(^|:)9443[[:space:]]'; then
    echo 'TCP port 9443 is still occupied; no listener was stopped automatically.' >&2
    exit 1
fi
if ss -Hlnpt | grep -E '(^|:)19444[[:space:]]'; then
    echo 'TCP port 19444 is occupied; check the old portal and other local services.' >&2
    exit 1
fi

for binary in bin/meshwayd-linux bin/meshway-linux; do
    [[ -x $binary ]] || { echo "Missing Linux binary: $binary" >&2; exit 1; }
done
id meshway >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/meshway --shell /usr/sbin/nologin meshway
install -d -o root -g root -m 0755 "$root/bin" "$root/web" "$root/deploy"
install -d -o meshway -g meshway -m 0700 /var/lib/meshway
install -m 0755 bin/meshwayd-linux "$root/bin/meshwayd"
install -m 0755 bin/meshway-linux "$root/bin/meshway"
install -m 0644 web/index.html web/app.js web/style.css "$root/web/"
install -m 0644 deploy/nginx.conf "$root/deploy/nginx.conf"
install -m 0644 deploy/meshway-control.service /etc/systemd/system/meshway-control.service
install -m 0644 deploy/meshway-web.service /etc/systemd/system/meshway-web.service
chown -R root:root "$root"
chmod 0755 "$root" "$root/bin" "$root/web" "$root/deploy"

systemctl daemon-reload
systemctl enable --now meshway-control.service meshway-web.service
curl --fail --silent --show-error --resolve "$host:9443:127.0.0.1" "https://$host:9443/api/v1/health"
printf '\nMeshway control is installed. UDP 51900 must be allowed by the provider firewall before exit nodes can be reached.\n'
printf 'The pre-existing tailscaled service was not modified.\n'
systemctl --no-pager --full status meshway-control.service meshway-web.service
