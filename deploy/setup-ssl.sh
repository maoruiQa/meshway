#!/bin/bash
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy/common.sh
. "$SCRIPT_DIR/common.sh"

ETC_DIR=${MESHWAY_ETC_DIR:-/etc/meshway}
SITE_ENV="$ETC_DIR/site.env"
TLS_ENV="$ETC_DIR/tls.env"
LE_ROOT=${MESHWAY_LE_ROOT:-/etc/letsencrypt}
RENEWAL_HOOKS_DIR=${MESHWAY_RENEWAL_HOOKS_DIR:-/etc/letsencrypt/renewal-hooks/deploy}
DEFAULT_DOMAIN=de.ikunhome.dpdns.org
CLOUDFLARE_CREDENTIALS="$ETC_DIR/cloudflare.ini"

log() { printf '[meshway-ssl] %s\n' "$*"; }
die() { printf '[meshway-ssl] 错误：%s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
用法: setup-ssl.sh [选项]

为 Meshway 网页端选择并准备 HTTPS/TLS 证书。可单独运行，也可由 deploy.sh 调用。

选项:
  --domain DOMAIN             证书域名（默认读取 /etc/meshway/site.env，否则 de.ikunhome.dpdns.org）
  --method METHOD             existing | http-01 | dns-cloudflare | dns-manual | auto
                              existing       使用已有证书（用 --cert-file/--key-file 指定路径）
                              http-01        Let's Encrypt HTTP-01（需要域名解析到本机且 TCP 80 可访问）
                              dns-cloudflare Let's Encrypt DNS-01 + Cloudflare API Token（支持自动续期）
                              dns-manual     Let's Encrypt DNS-01 手动添加 TXT 记录（任意 DNS 服务商）
                              auto           有有效证书则复用，否则尝试 HTTP-01
  --email EMAIL               Let's Encrypt 账户邮箱（可留空）
  --cert-file PATH            existing 方案的证书全链文件（fullchain.pem）
  --key-file PATH             existing 方案的私钥文件
  --cf-credentials-file PATH  使用已有的 Cloudflare 凭据文件（格式: dns_cloudflare_api_token = ...）
  --force-renewal             即使现有证书有效也重新申请
  --dry-run                   只做检查和打印计划，不申请证书、不修改文件
  -h, --help                  显示此帮助

环境变量:
  CF_DNS_API_TOKEN            Cloudflare API Token（需要 Zone:DNS:Edit 权限；也可交互输入）
  CLOUDFLARE_API_TOKEN        同上，作为 CF_DNS_API_TOKEN 的备用变量名
  MESHWAY_ETC_DIR             配置目录，默认 /etc/meshway（测试用）
  MESHWAY_LE_ROOT             Let's Encrypt 目录，默认 /etc/letsencrypt（测试用）

示例:
  sudo bash deploy/setup-ssl.sh --domain de.ikunhome.dpdns.org --method http-01 --email you@example.com
  CF_DNS_API_TOKEN=... sudo -E bash deploy/setup-ssl.sh --method dns-cloudflare
EOF
}

domain=""
method=""
email=""
cert_file=""
key_file=""
cf_credentials=""
force_renewal=0
dry_run=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) [[ $# -ge 2 ]] || die "--domain 需要参数"; domain=$2; shift 2 ;;
        --domain=*) domain=${1#*=}; shift ;;
        --method) [[ $# -ge 2 ]] || die "--method 需要参数"; method=$2; shift 2 ;;
        --method=*) method=${1#*=}; shift ;;
        --email) [[ $# -ge 2 ]] || die "--email 需要参数"; email=$2; shift 2 ;;
        --email=*) email=${1#*=}; shift ;;
        --cert-file) [[ $# -ge 2 ]] || die "--cert-file 需要参数"; cert_file=$2; shift 2 ;;
        --cert-file=*) cert_file=${1#*=}; shift ;;
        --key-file) [[ $# -ge 2 ]] || die "--key-file 需要参数"; key_file=$2; shift 2 ;;
        --key-file=*) key_file=${1#*=}; shift ;;
        --cf-credentials-file) [[ $# -ge 2 ]] || die "--cf-credentials-file 需要参数"; cf_credentials=$2; shift 2 ;;
        --cf-credentials-file=*) cf_credentials=${1#*=}; shift ;;
        --force-renewal) force_renewal=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数：$1（使用 --help 查看帮助）" ;;
    esac
done

if [[ $dry_run -ne 1 && $EUID -ne 0 ]]; then
    die '请使用 root 运行（例如 sudo bash deploy/setup-ssl.sh ...）'
fi

[[ -n $domain ]] || domain=$(mw_read_env_value "$SITE_ENV" MESHWAY_DOMAIN)
domain=${domain:-$DEFAULT_DOMAIN}
domain=$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]')
mw_valid_domain "$domain" || die "域名格式无效：$domain"

saved_cert=$(mw_read_env_value "$TLS_ENV" MESHWAY_TLS_CERT)
saved_key=$(mw_read_env_value "$TLS_ENV" MESHWAY_TLS_KEY)
existing_cert=${saved_cert:-$LE_ROOT/live/$domain/fullchain.pem}
existing_key=${saved_key:-$LE_ROOT/live/$domain/privkey.pem}
[[ -z $cert_file ]] || existing_cert=$cert_file
[[ -z $key_file ]] || existing_key=$key_file
mw_valid_path "$existing_cert" || die "证书路径不合法：$existing_cert（仅允许绝对路径和字母数字 . _ / -）"
mw_valid_path "$existing_key" || die "私钥路径不合法：$existing_key（仅允许绝对路径和字母数字 . _ / -）"
[[ -z $cf_credentials ]] || [[ -r $cf_credentials ]] || die "Cloudflare 凭据文件不可读：$cf_credentials"

if [[ -z $method ]]; then
    method=${MESHWAY_SSL_METHOD:-auto}
fi
case "$method" in
    auto|existing|http-01|dns-cloudflare|dns-manual) ;;
    *) die "未知 SSL 方案：$method（可选 existing / http-01 / dns-cloudflare / dns-manual / auto）" ;;
esac

if [[ $method == auto ]]; then
    if mw_check_cert "$domain" "$existing_cert" "$existing_key"; then
        method=existing
    elif mw_port_in_use 80; then
        die '未找到有效证书，且 TCP 80 被占用，无法使用 HTTP-01；请改用 --method dns-cloudflare 或 --method dns-manual。'
    else
        method=http-01
    fi
fi

certbot_dir_args=()
if [[ $LE_ROOT != /etc/letsencrypt ]]; then
    certbot_dir_args=(
        --config-dir "$LE_ROOT"
        --work-dir "${MESHWAY_LE_WORK_DIR:-$LE_ROOT/work}"
        --logs-dir "${MESHWAY_LE_LOGS_DIR:-$LE_ROOT/logs}"
    )
fi

account_args=()
if [[ -n $email ]]; then
    account_args+=(--email "$email")
elif ! find "$LE_ROOT/accounts" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null | grep -q .; then
    account_args+=(--register-unsafely-without-email)
fi

ensure_certbot() {
    command -v certbot >/dev/null 2>&1 && return 0
    command -v apt-get >/dev/null 2>&1 || die '未找到 certbot，且系统没有 apt-get；请先安装 certbot。'
    log '正在安装 certbot...'
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends certbot
    command -v certbot >/dev/null 2>&1 || die 'certbot 安装失败。'
}

ensure_cloudflare_plugin() {
    if certbot plugins 2>/dev/null | grep -q 'dns-cloudflare'; then
        return 0
    fi
    command -v apt-get >/dev/null 2>&1 || die '未找到 certbot dns-cloudflare 插件，且系统没有 apt-get；请先安装 python3-certbot-dns-cloudflare。'
    log '正在安装 Cloudflare DNS 插件 python3-certbot-dns-cloudflare...'
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-certbot-dns-cloudflare
    certbot plugins 2>/dev/null | grep -q 'dns-cloudflare' || die 'Cloudflare DNS 插件安装后仍不可用。'
}

write_cloudflare_token() {
    local token=$1 tmp
    install -d -o root -g root -m 0700 "$ETC_DIR"
    tmp="$CLOUDFLARE_CREDENTIALS.tmp.$$"
    printf 'dns_cloudflare_api_token = %s\n' "$token" > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$CLOUDFLARE_CREDENTIALS"
}

install_cloudflare_credentials() {
    install -d -o root -g root -m 0700 "$ETC_DIR"
    if [[ "$(realpath -m "$cf_credentials")" == "$(realpath -m "$CLOUDFLARE_CREDENTIALS")" ]]; then
        chmod 0600 "$CLOUDFLARE_CREDENTIALS"
    else
        install -o root -g root -m 0600 "$cf_credentials" "$CLOUDFLARE_CREDENTIALS"
    fi
}

write_tls_env() {
    local cert=$1 key=$2 tmp
    mw_valid_path "$cert" || die "证书路径不合法：$cert"
    mw_valid_path "$key" || die "私钥路径不合法：$key"
    install -d -o root -g root -m 0700 "$ETC_DIR"
    tmp="$TLS_ENV.tmp.$$"
    {
        printf "MESHWAY_TLS_CERT='%s'\n" "$cert"
        printf "MESHWAY_TLS_KEY='%s'\n" "$key"
    } > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$TLS_ENV"
}

install_renewal_hook() {
    local src="$SCRIPT_DIR/certbot-deploy-hook.sh"
    [[ -f $src ]] || return 0
    install -d -o root -g root -m 0755 "$RENEWAL_HOOKS_DIR"
    install -o root -g root -m 0755 "$src" "$RENEWAL_HOOKS_DIR/meshway.sh"
}

result_cert=""
result_key=""

case "$method" in
    existing)
        result_cert=$existing_cert
        result_key=$existing_key
        if ! mw_check_cert "$domain" "$result_cert" "$result_key"; then
            die "已有证书不可用：$(mw_cert_problem "$domain" "$result_cert" "$result_key")。请修正证书路径，或改用 Let's Encrypt 方案。"
        fi
        log "复用已有证书：$result_cert"
        ;;
    http-01)
        result_cert="$LE_ROOT/live/$domain/fullchain.pem"
        result_key="$LE_ROOT/live/$domain/privkey.pem"
        if mw_check_cert "$domain" "$result_cert" "$result_key" && (( force_renewal == 0 )); then
            log "现有证书仍有效，跳过重新申请：$result_cert"
        else
            if mw_port_in_use 80; then
                die 'TCP 80 已被其他服务占用，HTTP-01 无法使用；请改用 --method dns-cloudflare 或 --method dns-manual。'
            fi
            if ! getent ahosts "$domain" >/dev/null 2>&1; then
                die "域名 $domain 无法解析。请先把 A/AAAA 记录指向本服务器，再使用 HTTP-01（或改用 DNS-01 方案）。"
            fi
            log "域名解析结果：$(getent ahosts "$domain" | awk '{print $1}' | sort -u | tr '\n' ' ')"
            if (( dry_run )); then
                log "[dry-run] 将使用 Let's Encrypt HTTP-01 申请证书：$domain"
            else
                ensure_certbot
                log '正在通过 Let's Encrypt HTTP-01 申请证书（临时监听 TCP 80）...'
                certbot_args=(
                    certonly --standalone --preferred-challenges http --http-01-port 80
                    --cert-name "$domain" -d "$domain"
                    --non-interactive --agree-tos --no-eff-email
                )
                if (( force_renewal )); then
                    certbot_args+=(--force-renewal)
                else
                    certbot_args+=(--keep-until-expiring)
                fi
                certbot_args+=("${account_args[@]}" "${certbot_dir_args[@]}")
                if ! certbot "${certbot_args[@]}"; then
                    die "certbot HTTP-01 申请失败。请检查域名 A/AAAA 是否指向本机、云防火墙是否放行 TCP 80，或改用 DNS 方案。"
                fi
            fi
        fi
        ;;
    dns-cloudflare)
        result_cert="$LE_ROOT/live/$domain/fullchain.pem"
        result_key="$LE_ROOT/live/$domain/privkey.pem"
        if mw_check_cert "$domain" "$result_cert" "$result_key" && (( force_renewal == 0 )); then
            log "现有证书仍有效，跳过重新申请：$result_cert（如需切换到 Cloudflare 自动续期，请加 --force-renewal）"
        else
            token="${CF_DNS_API_TOKEN:-${CLOUDFLARE_API_TOKEN:-}}"
            token=${token//$'\r'/}
            token=${token//$'\n'/}
            if [[ -n $token && $token =~ [[:space:]] ]]; then
                die 'Cloudflare API Token 包含空白字符，请检查环境变量。'
            fi
            if (( dry_run )); then
                if [[ -n $cf_credentials || -n $token || -r $CLOUDFLARE_CREDENTIALS ]]; then
                    log "[dry-run] 将使用 Cloudflare DNS-01 申请证书：$domain"
                elif [[ -t 0 ]]; then
                    log "[dry-run] 将使用 Cloudflare DNS-01 申请证书：$domain（实际运行时会提示输入 API Token）"
                else
                    log "[dry-run] 未检测到 Cloudflare API Token；实际运行需要 CF_DNS_API_TOKEN 或 --cf-credentials-file"
                fi
            else
                ensure_certbot
                ensure_cloudflare_plugin
                if [[ -n $cf_credentials ]]; then
                    install_cloudflare_credentials
                elif [[ -n $token ]]; then
                    write_cloudflare_token "$token"
                elif [[ -r $CLOUDFLARE_CREDENTIALS ]]; then
                    chmod 0600 "$CLOUDFLARE_CREDENTIALS"
                    log "复用已有 Cloudflare 凭据：$CLOUDFLARE_CREDENTIALS"
                elif [[ -t 0 ]]; then
                    read -r -s -p 'Cloudflare API Token（需要 Zone:DNS:Edit 权限，输入不回显）: ' token
                    printf '\n'
                    token=${token//$'\r'/}
                    token=${token//$'\n'/}
                    [[ -n $token ]] || die '未输入 Cloudflare API Token。'
                    [[ ! $token =~ [[:space:]] ]] || die 'Cloudflare API Token 包含空白字符。'
                    write_cloudflare_token "$token"
                else
                    die '缺少 Cloudflare API Token：请设置 CF_DNS_API_TOKEN，或使用 --cf-credentials-file 指定凭据文件，或在交互终端中运行。'
                fi
                log '正在通过 Cloudflare DNS-01 申请证书（等待 DNS 传播，最长约 30 秒）...'
                certbot_args=(
                    certonly --dns-cloudflare
                    --dns-cloudflare-credentials "$CLOUDFLARE_CREDENTIALS"
                    --dns-cloudflare-propagation-seconds 30
                    --cert-name "$domain" -d "$domain"
                    --non-interactive --agree-tos --no-eff-email
                )
                if (( force_renewal )); then
                    certbot_args+=(--force-renewal)
                else
                    certbot_args+=(--keep-until-expiring)
                fi
                certbot_args+=("${account_args[@]}" "${certbot_dir_args[@]}")
                if ! certbot "${certbot_args[@]}"; then
                    die 'certbot Cloudflare DNS-01 申请失败。请检查 Token 是否具有该域名的 Zone:DNS:Edit 权限，以及域名是否托管在 Cloudflare。'
                fi
            fi
        fi
        ;;
    dns-manual)
        result_cert="$LE_ROOT/live/$domain/fullchain.pem"
        result_key="$LE_ROOT/live/$domain/privkey.pem"
        if mw_check_cert "$domain" "$result_cert" "$result_key" && (( force_renewal == 0 )); then
            log "现有证书仍有效，跳过重新申请：$result_cert"
        else
            if (( dry_run )); then
                log "[dry-run] 将使用 Let's Encrypt DNS-01 手动 TXT 方式申请证书：$domain"
            else
                [[ -t 0 ]] || die '手动 DNS-01 需要交互终端；非交互环境请使用 --method dns-cloudflare、--method http-01 或 --method existing。'
                ensure_certbot
                log "即将在 DNS 服务商添加 _acme-challenge.$domain 的 TXT 记录；请按 certbot 提示操作。"
                log '注意：手动 DNS 方式无法自动续期，证书到期前需要重新运行本脚本。'
                certbot_args=(
                    certonly --manual --preferred-challenges dns
                    --cert-name "$domain" -d "$domain"
                    --agree-tos --no-eff-email
                )
                if (( force_renewal )); then
                    certbot_args+=(--force-renewal)
                fi
                certbot_args+=("${account_args[@]}" "${certbot_dir_args[@]}")
                if ! certbot "${certbot_args[@]}"; then
                    die 'certbot 手动 DNS-01 申请失败。请确认 TXT 记录已保存并等待 DNS 生效后重试。'
                fi
            fi
        fi
        ;;
esac

if ! mw_check_cert "$domain" "$result_cert" "$result_key"; then
    die "SSL 证书校验失败：$(mw_cert_problem "$domain" "$result_cert" "$result_key")"
fi

if (( dry_run )); then
    log "[dry-run] 方案=$method"
    log "[dry-run] 证书=$result_cert"
    log "[dry-run] 私钥=$result_key"
    exit 0
fi

write_tls_env "$result_cert" "$result_key"
install_renewal_hook
log "SSL 证书方案：$method"
log "证书路径：$result_cert"
log "到期时间：$(mw_cert_not_after "$result_cert")"
