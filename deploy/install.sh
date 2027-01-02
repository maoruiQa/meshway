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

exit_port=$(sed -n 's/^Environment=MESHWAY_RELAY_PORT=//p' deploy/meshway-control.service | tr -d '\r' | tail -n 1)
if [[ -f /etc/meshway/relay.env ]]; then exit_port=$(sed -n 's/^MESHWAY_RELAY_PORT=//p' /etc/meshway/relay.env | tr -d '\r'); fi
[[ $exit_port =~ ^[0-9]+$ ]] && (( exit_port >= 1 && exit_port <= 65535 )) || { echo 'Invalid MESHWAY_RELAY_PORT in the service unit.' >&2; exit 1; }
if ss -Hlnupt | grep -E "(:)$exit_port[[:space:]]" | grep -v '"meshway-relay"'; then
    echo 'Relay port conflict' >&2; exit 1
fi
if ss -Hlnpt | grep -E '(^|:)9443[[:space:]]' && ! systemctl is-active --quiet meshway-web; then
    echo 'TCP port 9443 is still occupied; no listener was stopped automatically.' >&2
    exit 1
fi
if ss -Hlnpt | grep -E '(^|:)19444[[:space:]]' && ! systemctl is-active --quiet meshway-control; then
    echo 'TCP port 19444 is occupied; check the old portal and other local services.' >&2
    exit 1
fi

for binary in bin/meshway-relay-linux bin/meshwayd-linux bin/meshway-linux; do
    [[ -f $binary ]] || { echo "Missing Linux binary: $binary" >&2; exit 1; }
done
id meshway >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/meshway --shell /usr/sbin/nologin meshway
install -d -o root -g root -m 0755 "$root/bin" "$root/web" "$root/deploy"
install -d -o meshway -g meshway -m 0700 /var/lib/meshway
install -m 0755 bin/meshway-relay-linux "$root/bin/meshway-relay"
install -m 0755 bin/meshwayd-linux "$root/bin/meshwayd"
install -m 0755 bin/meshway-linux "$root/bin/meshway"
for asset in index.html app.js style.css; do
    [[ "web/$asset" -ef "$root/web/$asset" ]] || install -m 0644 "web/$asset" "$root/web/$asset"
done
[[ deploy/nginx.conf -ef "$root/deploy/nginx.conf" ]] || install -m 0644 deploy/nginx.conf "$root/deploy/nginx.conf"
install -m 0644 deploy/meshway-relay.service /etc/systemd/system/meshway-relay.service
install -m 0644 deploy/meshway-control.service /etc/systemd/system/meshway-control.service
install -m 0644 deploy/meshway-web.service /etc/systemd/system/meshway-web.service
chown -R root:root "$root"
chmod 0755 "$root" "$root/bin" "$root/web" "$root/deploy"

install -d -o root -g root -m 0700 /etc/meshway
if [[ ! -e /etc/meshway/bootstrap.env ]]; then
    printf 'MESHWAY_BOOTSTRAP_PASSWORD=%s\n' "$(openssl rand -hex 24)" > /etc/meshway/bootstrap.env
    chmod 0600 /etc/meshway/bootstrap.env
elif ! grep -Eq '^MESHWAY_BOOTSTRAP_PASSWORD=[0-9a-f]{48}$' /etc/meshway/bootstrap.env; then
    echo 'The existing /etc/meshway/bootstrap.env is invalid; refusing to replace it.' >&2
    exit 1
fi

systemctl daemon-reload
systemctl enable meshway-relay.service meshway-control.service meshway-web.service
systemctl restart meshway-relay.service
systemctl restart meshway-control.service
systemctl restart meshway-web.service
health_url="https://$host:9443/api/v1/health"
healthy=0
for _ in {1..30}; do
    if curl --fail --silent --resolve "$host:9443:127.0.0.1" "$health_url" -o /dev/null; then
        healthy=1
        break
    fi
    sleep 1
done
if [[ $healthy != 1 ]]; then
    curl --fail --silent --show-error --resolve "$host:9443:127.0.0.1" "$health_url"
    exit 1
fi
curl --fail --silent --show-error --resolve "$host:9443:127.0.0.1" "$health_url"
printf '\nMeshway control is installed. UDP and TCP %s must be allowed by the provider firewall before exit nodes can be reached.\n' "$exit_port"
printf 'The pre-existing tailscaled service was not modified.\n'
systemctl --no-pager --full status meshway-relay.service meshway-control.service meshway-web.service
