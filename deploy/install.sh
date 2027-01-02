#!/bin/bash
set -euo pipefail
umask 077

root=/opt/meshway
default_domain=de.ikunhome.dpdns.org
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=${MESHWAY_SOURCE_DIR:-$(cd -- "$script_dir/.." && pwd)}
# shellcheck source=deploy/common.sh
. "$script_dir/common.sh"

etc_dir=${MESHWAY_ETC_DIR:-/etc/meshway}
site_env="$etc_dir/site.env"
tls_env="$etc_dir/tls.env"
renewal_hook_dir=${MESHWAY_RENEWAL_HOOKS_DIR:-/etc/letsencrypt/renewal-hooks/deploy}

log() { printf '[meshway-install] %s\n' "$*"; }
die() { printf '[meshway-install] 错误：%s\n' "$*" >&2; exit 1; }

[[ $EUID == 0 ]] || die '请使用 root 运行（例如 sudo bash deploy/deploy.sh）。'
[[ $(uname -m) == x86_64 && -f /etc/debian_version ]] || die '目标系统必须是 Debian x86-64。'

host_override=${MESHWAY_DOMAIN:-}
port_override=${MESHWAY_WEB_PORT:-}
cert_override=${MESHWAY_TLS_CERT:-}
key_override=${MESHWAY_TLS_KEY:-}

site_domain=$(mw_read_env_value "$site_env" MESHWAY_DOMAIN)
site_port=$(mw_read_env_value "$site_env" MESHWAY_WEB_PORT)
file_cert=$(mw_read_env_value "$tls_env" MESHWAY_TLS_CERT)
file_key=$(mw_read_env_value "$tls_env" MESHWAY_TLS_KEY)

host=${host_override:-${site_domain:-$default_domain}}
host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
port=${port_override:-${site_port:-9443}}
cert=${cert_override:-${file_cert:-/etc/letsencrypt/live/$host/fullchain.pem}}
key=${key_override:-${file_key:-/etc/letsencrypt/live/$host/privkey.pem}}

mw_valid_domain "$host" || die "域名格式无效：$host"
mw_valid_port "$port" || die "网页 HTTPS 端口无效：$port"
port=$((10#$port))
(( port != 80 )) || die '网页 HTTPS 端口不能使用 80；请改用 443 或 9443 等端口。'
mw_valid_path "$cert" || die "证书路径不合法：$cert"
mw_valid_path "$key" || die "私钥路径不合法：$key"

for command in nginx openssl curl systemctl install ss ip nft getent; do
    command -v "$command" >/dev/null || die "缺少命令：$command。请先运行 sudo bash deploy/deploy.sh 安装依赖。"
done

if ! mw_check_cert "$host" "$cert" "$key"; then
    die "SSL 证书不可用：$(mw_cert_problem "$host" "$cert" "$key")。请先运行 sudo bash deploy/setup-ssl.sh 准备证书。"
fi
if ! getent ahosts "$host" >/dev/null 2>&1; then
    log "警告：域名 $host 当前无法解析；请把 A/AAAA 记录指向本服务器，否则客户端无法通过域名访问。"
fi

if ip route show 10.239.0.0/16 | grep -q .; then
    die 'The Meshway overlay 10.239.0.0/16 conflicts with an existing route; change the overlay before installation.'
fi

for file in "$source_dir/web/index.html" "$source_dir/web/app.js" "$source_dir/web/style.css" \
    "$source_dir/deploy/templates/nginx.conf.in" "$source_dir/deploy/templates/meshway-relay.service.in" \
    "$source_dir/deploy/meshway-control.service" "$source_dir/deploy/meshway-web.service"; do
    [[ -f $file ]] || die "缺少部署文件：$file"
done

exit_port=$(sed -n 's/^Environment=MESHWAY_RELAY_PORT=//p' "$source_dir/deploy/meshway-control.service" | tr -d '\r' | tail -n 1)
if [[ -f /etc/meshway/relay.env ]]; then
    exit_port=$(sed -n 's/^MESHWAY_RELAY_PORT=//p' /etc/meshway/relay.env | tr -d '\r' | tail -n 1)
fi
[[ $exit_port =~ ^[0-9]+$ ]] && (( exit_port >= 1 && exit_port <= 65535 )) || die 'Invalid MESHWAY_RELAY_PORT in the service unit.'
if ss -Hlnupt | grep -E "(:)$exit_port[[:space:]]" | grep -v '"meshway-relay"'; then
    die 'Relay port conflict'
fi
if ss -Hlnpt | grep -E "(:)$port[[:space:]]"; then
    if ! systemctl is-active --quiet meshway-web || ! grep -Eq "listen[[:space:]]+$port[[:space:]]+ssl;" "$root/deploy/nginx.conf" 2>/dev/null; then
        die "TCP port $port is still occupied; no listener was stopped automatically."
    fi
fi
if ss -Hlnpt | grep -E '(^|:)19444[[:space:]]' && ! systemctl is-active --quiet meshway-control; then
    die 'TCP port 19444 is occupied; check the old portal and other local services.'
fi

binary_dir=${MESHWAY_BINARY_DIR:-}
if [[ -n $binary_dir ]]; then
    for binary in meshway-linux meshwayd-linux meshway-relay-linux; do
        [[ -f "$binary_dir/$binary" ]] || die "Missing Linux binary: $binary_dir/$binary"
    done
elif [[ -f "$source_dir/bin/meshway-linux" && -f "$source_dir/bin/meshwayd-linux" && -f "$source_dir/bin/meshway-relay-linux" ]]; then
    binary_dir="$source_dir/bin"
elif [[ -f "$source_dir/dist/meshway-linux" && -f "$source_dir/dist/meshwayd-linux" && -f "$source_dir/dist/meshway-relay-linux" ]]; then
    binary_dir="$source_dir/dist"
elif [[ -f "$root/bin/meshway" && -f "$root/bin/meshwayd" && -f "$root/bin/meshway-relay" ]]; then
    binary_dir=""
else
    die '未找到 Linux 二进制文件。请使用 sudo bash deploy/deploy.sh（会自动下载发布版），或先构建并放到 dist/。'
fi

id meshway >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/meshway --shell /usr/sbin/nologin meshway
install -d -o root -g root -m 0755 "$root/bin" "$root/web" "$root/deploy" "$root/deploy/templates"
chmod 0755 "$root/web"
install -d -o meshway -g meshway -m 0700 /var/lib/meshway
install -d -o root -g root -m 0755 /var/log/meshway-web /run/meshway-web

if [[ -n $binary_dir ]]; then
    install -o root -g root -m 0755 "$binary_dir/meshway-relay-linux" "$root/bin/meshway-relay"
    install -o root -g root -m 0755 "$binary_dir/meshwayd-linux" "$root/bin/meshwayd"
    install -o root -g root -m 0755 "$binary_dir/meshway-linux" "$root/bin/meshway"
    for asset in meshway-windows-amd64.exe wintun.dll Wintun-LICENSE.txt; do
        if [[ -f "$binary_dir/$asset" ]]; then
            mode=0644
            [[ $asset == *.exe ]] && mode=0755
            install -o root -g root -m "$mode" "$binary_dir/$asset" "$root/bin/$asset"
        fi
    done
fi

install_if_different() {
    local src=$1 dst=$2 mode=$3
    if [[ -e $dst && $src -ef $dst ]]; then
        chmod "$mode" "$dst"
    else
        install -o root -g root -m "$mode" "$src" "$dst"
    fi
}

for asset in index.html app.js style.css; do
    install_if_different "$source_dir/web/$asset" "$root/web/$asset" 0644
done

for asset in install.sh setup-ssl.sh deploy.sh certbot-deploy-hook.sh common.sh; do
    [[ -f "$source_dir/deploy/$asset" ]] || die "缺少部署脚本：deploy/$asset"
    install_if_different "$source_dir/deploy/$asset" "$root/deploy/$asset" 0755
done
for template in nginx.conf.in meshway-relay.service.in; do
    install_if_different "$source_dir/deploy/templates/$template" "$root/deploy/templates/$template" 0644
done

install -o root -g root -m 0644 "$source_dir/deploy/meshway-control.service" /etc/systemd/system/meshway-control.service
install -o root -g root -m 0644 "$source_dir/deploy/meshway-web.service" /etc/systemd/system/meshway-web.service

render_template() {
    local src=$1 dst=$2
    sed -e "s|@MESHWAY_DOMAIN@|$host|g" \
        -e "s|@MESHWAY_WEB_PORT@|$port|g" \
        -e "s|@MESHWAY_TLS_CERT@|$cert|g" \
        -e "s|@MESHWAY_TLS_KEY@|$key|g" "$src" > "$dst"
}

nginx_conf="$root/deploy/nginx.conf"
nginx_tmp="$root/deploy/nginx.conf.tmp.$$"
render_template "$source_dir/deploy/templates/nginx.conf.in" "$nginx_tmp"
chmod 0644 "$nginx_tmp"
if ! nginx -t -c "$nginx_tmp"; then
    rm -f "$nginx_tmp"
    die '生成的 nginx 配置未通过 nginx -t，未替换现有配置。'
fi
mv -f "$nginx_tmp" "$nginx_conf"

relay_unit_tmp="/etc/systemd/system/meshway-relay.service.tmp.$$"
render_template "$source_dir/deploy/templates/meshway-relay.service.in" "$relay_unit_tmp"
chmod 0644 "$relay_unit_tmp"
mv -f "$relay_unit_tmp" /etc/systemd/system/meshway-relay.service

install -d -o root -g root -m 0755 "$renewal_hook_dir"
install_if_different "$source_dir/deploy/certbot-deploy-hook.sh" "$renewal_hook_dir/meshway.sh" 0755

install -d -o root -g root -m 0700 "$etc_dir"
if [[ ! -e "$etc_dir/bootstrap.env" ]]; then
    printf 'MESHWAY_BOOTSTRAP_PASSWORD=%s\n' "$(openssl rand -hex 24)" > "$etc_dir/bootstrap.env"
    chmod 0600 "$etc_dir/bootstrap.env"
elif ! grep -Eq '^MESHWAY_BOOTSTRAP_PASSWORD=[0-9a-f]{48}$' "$etc_dir/bootstrap.env"; then
    die "The existing $etc_dir/bootstrap.env is invalid; refusing to replace it."
fi

chown -R root:root "$root"
chmod 0755 "$root" "$root/bin" "$root/web" "$root/deploy" "$root/deploy/templates"
chmod 0755 "$root/deploy/"*.sh "$root/deploy/certbot-deploy-hook.sh" 2>/dev/null || true

systemctl daemon-reload
systemctl enable meshway-relay.service meshway-control.service meshway-web.service
systemctl restart meshway-relay.service
systemctl restart meshway-control.service
systemctl restart meshway-web.service

health_url="https://$host:$port/api/v1/health"
resolve_target="$host:$port:127.0.0.1"
healthy=0
for _ in {1..30}; do
    if curl --fail --silent --max-time 5 --resolve "$resolve_target" "$health_url" -o /dev/null; then
        healthy=1
        break
    fi
    sleep 1
done
if [[ $healthy != 1 ]]; then
    curl --fail --silent --show-error --max-time 5 --resolve "$resolve_target" "$health_url"
    exit 1
fi
curl --fail --silent --show-error --max-time 5 --resolve "$resolve_target" "$health_url"

url_port=":$port"
[[ $port == 443 ]] && url_port=""
printf '\n'
log "Meshway 已部署完成。管理网页：https://$host$url_port"
log "首次登录用户名 admin；临时密码位于 $etc_dir/bootstrap.env（权限 0600），首次登录必须修改。"
log "UDP and TCP $exit_port must be allowed by the provider firewall before exit nodes can be reached."
printf 'The pre-existing tailscaled service was not modified.\n'
systemctl --no-pager --full status meshway-relay.service meshway-control.service meshway-web.service
