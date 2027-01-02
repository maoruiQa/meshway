#!/bin/bash
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=deploy/common.sh
. "$SCRIPT_DIR/common.sh"

SOURCE_DIR=${MESHWAY_SOURCE_DIR:-$(cd -- "$SCRIPT_DIR/.." && pwd)}
ETC_DIR=${MESHWAY_ETC_DIR:-/etc/meshway}
SITE_ENV="$ETC_DIR/site.env"
TLS_ENV="$ETC_DIR/tls.env"
DEFAULT_DOMAIN=de.ikunhome.dpdns.org
DEFAULT_PORT=9443
GITHUB_REPO=maoruiQa/meshway
GITHUB_RELEASE_BASE=${MESHWAY_RELEASE_BASE:-https://github.com/$GITHUB_REPO/releases}
GITHUB_API_BASE=${MESHWAY_GITHUB_API_BASE:-https://api.github.com/repos/$GITHUB_REPO}
DEFAULT_RELEASE_TAG=v0.1.5-preview

log() { printf '[meshway-deploy] %s\n' "$*"; }
die() { printf '[meshway-deploy] 错误：%s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
用法: deploy.sh [选项]

在 Debian x86-64 服务器上一键部署 Meshway，并在交互菜单中选择 SSL 证书方案。
没有本地构建产物时，会自动从 GitHub Release 下载 Linux 二进制并校验 SHA-256。

选项:
  --domain DOMAIN             网页/证书域名（默认读取 /etc/meshway/site.env，否则 de.ikunhome.dpdns.org）
  --web-port PORT             网页 HTTPS 端口（默认 9443；443 为标准 HTTPS 端口，需未被占用）
  --ssl-method METHOD         existing | http-01 | dns-cloudflare | dns-manual | auto
                              不指定且为交互终端时会显示中文菜单供选择
  --email EMAIL               Let's Encrypt 通知邮箱（可留空）
  --cf-credentials-file PATH  Cloudflare DNS 凭据文件；也可用环境变量 CF_DNS_API_TOKEN
  --cert-file PATH            existing 方案的证书全链文件
  --key-file PATH             existing 方案的私钥文件
  --force-renewal             即使证书仍有效也强制重新申请（谨慎使用，可能触发 Let's Encrypt 频率限制）
  --release-tag TAG           指定下载的 GitHub Release tag（默认 latest）
  --binary-dir DIR            使用指定目录中的 meshway-linux / meshwayd-linux / meshway-relay-linux
  --skip-packages             跳过 apt 依赖安装（依赖需已全部就绪）
  --non-interactive, -y       非交互模式（未指定 --ssl-method 时使用 auto）
  -h, --help                  显示此帮助

SSL 证书方案:
  existing        使用已有证书（自动检测 /etc/meshway/tls.env、Let's Encrypt 默认路径或 --cert-file/--key-file）
  http-01         Let's Encrypt HTTP-01，自动申请；要求域名 A/AAAA 指向本机且 TCP 80 可访问
  dns-cloudflare  Let's Encrypt DNS-01 + Cloudflare API Token，自动续期，不需要开放 80 端口
  dns-manual      Let's Encrypt DNS-01 手动添加 TXT 记录，适用于任意 DNS 服务商，不能自动续期
  auto            有有效证书则复用 existing，否则在 80 端口空闲时使用 http-01

示例:
  sudo bash deploy/deploy.sh
  sudo bash deploy/deploy.sh --non-interactive --domain vpn.example.com --web-port 443 \
      --ssl-method dns-cloudflare
  CF_DNS_API_TOKEN=... sudo -E bash deploy/deploy.sh -y --ssl-method dns-cloudflare
EOF
}

cli_domain=""
cli_port=""
cli_method=""
email=""
cf_credentials=""
cert_file=""
key_file=""
release_tag=""
binary_dir=""
force_renewal=0
noninteractive=0
skip_packages=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) [[ $# -ge 2 ]] || die "--domain 需要参数"; cli_domain=$2; shift 2 ;;
        --domain=*) cli_domain=${1#*=}; shift ;;
        --web-port) [[ $# -ge 2 ]] || die "--web-port 需要参数"; cli_port=$2; shift 2 ;;
        --web-port=*) cli_port=${1#*=}; shift ;;
        --ssl-method) [[ $# -ge 2 ]] || die "--ssl-method 需要参数"; cli_method=$2; shift 2 ;;
        --ssl-method=*) cli_method=${1#*=}; shift ;;
        --email) [[ $# -ge 2 ]] || die "--email 需要参数"; email=$2; shift 2 ;;
        --email=*) email=${1#*=}; shift ;;
        --cf-credentials-file) [[ $# -ge 2 ]] || die "--cf-credentials-file 需要参数"; cf_credentials=$2; shift 2 ;;
        --cf-credentials-file=*) cf_credentials=${1#*=}; shift ;;
        --cert-file) [[ $# -ge 2 ]] || die "--cert-file 需要参数"; cert_file=$2; shift 2 ;;
        --cert-file=*) cert_file=${1#*=}; shift ;;
        --key-file) [[ $# -ge 2 ]] || die "--key-file 需要参数"; key_file=$2; shift 2 ;;
        --key-file=*) key_file=${1#*=}; shift ;;
        --release-tag) [[ $# -ge 2 ]] || die "--release-tag 需要参数"; release_tag=$2; shift 2 ;;
        --release-tag=*) release_tag=${1#*=}; shift ;;
        --binary-dir) [[ $# -ge 2 ]] || die "--binary-dir 需要参数"; binary_dir=$2; shift 2 ;;
        --binary-dir=*) binary_dir=${1#*=}; shift ;;
        --force-renewal) force_renewal=1; shift ;;
        --skip-packages) skip_packages=1; shift ;;
        --non-interactive|-y) noninteractive=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数：$1（使用 --help 查看帮助）" ;;
    esac
done

[[ $EUID == 0 ]] || die '请使用 root 运行（例如 sudo bash deploy/deploy.sh）。'
[[ $(uname -m) == x86_64 && -f /etc/debian_version ]] || die '目标系统必须是 Debian x86-64。'

interactive=1
if (( noninteractive == 1 )) || [[ ! -t 0 ]]; then
    interactive=0
fi

site_domain=$(mw_read_env_value "$SITE_ENV" MESHWAY_DOMAIN)
site_port=$(mw_read_env_value "$SITE_ENV" MESHWAY_WEB_PORT)
explicit_domain=${cli_domain:-${MESHWAY_DOMAIN:-}}
explicit_port=${cli_port:-${MESHWAY_WEB_PORT:-}}
domain=${explicit_domain:-${site_domain:-$DEFAULT_DOMAIN}}
port=${explicit_port:-${site_port:-$DEFAULT_PORT}}

if (( interactive == 1 )); then
    if [[ -z $explicit_domain ]]; then
        read -r -p "Meshway 域名 [$domain]: " answer
        domain=${answer:-$domain}
    fi
    if [[ -z $explicit_port ]]; then
        read -r -p "网页 HTTPS 端口 [$port]（443 为标准 HTTPS 端口，需未被占用）: " answer
        port=${answer:-$port}
    fi
fi

domain=$(printf '%s' "$domain" | tr '[:upper:]' '[:lower:]')
mw_valid_domain "$domain" || die "域名格式无效：$domain"
mw_valid_port "$port" || die "网页 HTTPS 端口无效：$port"
port=$((10#$port))
(( port != 80 )) || die '网页 HTTPS 端口不能使用 80；请改用 443 或 9443 等端口。'

valid_method() {
    case "$1" in
        auto|existing|http-01|dns-cloudflare|dns-manual) return 0 ;;
        *) return 1 ;;
    esac
}

saved_cert=$(mw_read_env_value "$TLS_ENV" MESHWAY_TLS_CERT)
saved_key=$(mw_read_env_value "$TLS_ENV" MESHWAY_TLS_KEY)
existing_cert=${cert_file:-${saved_cert:-/etc/letsencrypt/live/$domain/fullchain.pem}}
existing_key=${key_file:-${saved_key:-/etc/letsencrypt/live/$domain/privkey.pem}}

method=${cli_method:-${MESHWAY_SSL_METHOD:-}}
if [[ -n $method ]]; then
    valid_method "$method" || die "未知 SSL 方案：$method（可选 existing / http-01 / dns-cloudflare / dns-manual / auto）"
fi

if [[ -z $method ]]; then
    if (( interactive == 1 )); then
        valid_existing=0
        if mw_check_cert "$domain" "$existing_cert" "$existing_key"; then
            valid_existing=1
        fi
        if (( valid_existing == 1 )); then
            default_choice=1
            existing_label="使用已有证书（检测到有效证书，推荐）"
        else
            default_choice=5
            existing_label="使用已有证书（需自行提供有效证书路径）"
        fi
        cat <<EOF

请选择 SSL 证书方案：
  1) $existing_label
  2) Let's Encrypt HTTP-01 自动申请（需域名解析到本机，且 TCP 80 可访问）
  3) Let's Encrypt DNS-01 + Cloudflare API Token（自动续期，无需开放 80 端口）
  4) Let's Encrypt DNS-01 手动添加 TXT 记录（任意 DNS 服务商，不能自动续期）
  5) 自动选择（有有效证书则复用，否则尝试 HTTP-01）
EOF
        read -r -p "请输入序号 [$default_choice]: " choice
        choice=${choice:-$default_choice}
        case "$choice" in
            1|existing) method=existing ;;
            2|http-01|http01) method=http-01 ;;
            3|dns-cloudflare|cloudflare) method=dns-cloudflare ;;
            4|dns-manual|manual) method=dns-manual ;;
            5|auto) method=auto ;;
            *) die "无效的 SSL 方案序号：$choice" ;;
        esac
    else
        method=auto
    fi
fi

if (( interactive == 1 )) && [[ -z $email ]]; then
    case "$method" in
        http-01|dns-cloudflare|dns-manual)
            read -r -p "Let's Encrypt 通知邮箱（可留空）: " email
            ;;
    esac
fi

apt_updated=0
install_packages() {
    local pkgs=("$@")
    (( ${#pkgs[@]} > 0 )) || return 0
    command -v apt-get >/dev/null 2>&1 || die '缺少依赖且系统没有 apt-get，无法自动安装。'
    if (( apt_updated == 0 )); then
        log '更新 apt 软件包索引...'
        apt-get update -qq
        apt_updated=1
    fi
    log "安装依赖包：${pkgs[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
}

tmp_dir=""
cleanup() {
    if [[ -n $tmp_dir && -d $tmp_dir ]]; then
        rm -rf "$tmp_dir"
    fi
}
trap cleanup EXIT

# Phase 1: tools needed before certificate acquisition / binary download.
if (( skip_packages == 0 )); then
    phase1=()
    command -v curl >/dev/null 2>&1 || phase1+=(curl)
    command -v openssl >/dev/null 2>&1 || phase1+=(openssl)
    [[ -f /etc/ssl/certs/ca-certificates.crt ]] || phase1+=(ca-certificates)
    case "$method" in
        http-01|dns-cloudflare|dns-manual)
            command -v certbot >/dev/null 2>&1 || phase1+=(certbot)
            ;;
    esac
    if (( ${#phase1[@]} > 0 )); then
        install_packages "${phase1[@]}"
    fi
fi

prepare_binaries() {
    local asset base tag
    if [[ -n $binary_dir ]]; then
        for asset in meshway-linux meshwayd-linux meshway-relay-linux; do
            [[ -f "$binary_dir/$asset" ]] || die "指定的二进制目录缺少文件：$binary_dir/$asset"
        done
        log "使用指定目录的 Linux 二进制：$binary_dir"
        return 0
    fi
    if [[ -f "$SOURCE_DIR/bin/meshway-linux" && -f "$SOURCE_DIR/bin/meshwayd-linux" && -f "$SOURCE_DIR/bin/meshway-relay-linux" ]]; then
        binary_dir="$SOURCE_DIR/bin"
        log "使用本地构建的 Linux 二进制：$binary_dir"
        return 0
    fi
    if [[ -f "$SOURCE_DIR/dist/meshway-linux" && -f "$SOURCE_DIR/dist/meshwayd-linux" && -f "$SOURCE_DIR/dist/meshway-relay-linux" ]]; then
        binary_dir="$SOURCE_DIR/dist"
        log "使用本地构建的 Linux 二进制：$binary_dir"
        return 0
    fi
    if [[ -f "$SOURCE_DIR/bin/meshway" && -f "$SOURCE_DIR/bin/meshwayd" && -f "$SOURCE_DIR/bin/meshway-relay" ]]; then
        tmp_dir=$(mktemp -d)
        ln -s "$SOURCE_DIR/bin/meshway" "$tmp_dir/meshway-linux"
        ln -s "$SOURCE_DIR/bin/meshwayd" "$tmp_dir/meshwayd-linux"
        ln -s "$SOURCE_DIR/bin/meshway-relay" "$tmp_dir/meshway-relay-linux"
        binary_dir="$tmp_dir"
        log '使用已安装的 Meshway Linux 二进制。'
        return 0
    fi

    command -v curl >/dev/null 2>&1 || die '未找到本地 Linux 二进制，且缺少 curl，无法从 GitHub Release 下载。'
    tmp_dir=$(mktemp -d)
    tag=${release_tag:-${MESHWAY_RELEASE_TAG:-}}
    if [[ -z $tag || $tag == latest ]]; then
        # /releases/latest ignores prereleases, so read the newest published release from the API.
        tag=$(curl -fsSL --max-time 15 "$GITHUB_API_BASE/releases" 2>/dev/null | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1 || true)
        tag=${tag:-$DEFAULT_RELEASE_TAG}
    fi
    base="$GITHUB_RELEASE_BASE/download/$tag"
    log "从 GitHub Release 下载 Linux 二进制（$tag）..."
    for asset in meshway-linux-amd64 meshwayd-linux-amd64 meshway-relay-linux-amd64 meshway-windows-amd64.exe wintun.dll Wintun-LICENSE.txt; do
        curl -fsSL --retry 3 --connect-timeout 15 "$base/$asset" -o "$tmp_dir/$asset" || die "下载失败：$base/$asset"
    done
    if curl -fsSL --retry 3 --connect-timeout 15 "$base/SHA256SUMS.txt" -o "$tmp_dir/SHA256SUMS.txt"; then
        if [[ -s "$tmp_dir/SHA256SUMS.txt" ]]; then
            (cd "$tmp_dir" && sha256sum -c --ignore-missing SHA256SUMS.txt >/dev/null) || die '发布文件 SHA-256 校验失败。'
            log '已校验发布文件 SHA-256。'
        fi
    else
        log '警告：未能获取 SHA256SUMS.txt，跳过校验。'
    fi
    chmod 0755 "$tmp_dir/"*-linux-amd64
    ln -sf meshway-linux-amd64 "$tmp_dir/meshway-linux"
    ln -sf meshwayd-linux-amd64 "$tmp_dir/meshwayd-linux"
    ln -sf meshway-relay-linux-amd64 "$tmp_dir/meshway-relay-linux"
    binary_dir="$tmp_dir"
}

prepare_binaries

ssl_args=(--domain "$domain" --method "$method")
[[ -z $email ]] || ssl_args+=(--email "$email")
[[ -z $cf_credentials ]] || ssl_args+=(--cf-credentials-file "$cf_credentials")
[[ -z $cert_file ]] || ssl_args+=(--cert-file "$cert_file")
[[ -z $key_file ]] || ssl_args+=(--key-file "$key_file")
(( force_renewal == 0 )) || ssl_args+=(--force-renewal)
MESHWAY_ETC_DIR="$ETC_DIR" bash "$SOURCE_DIR/deploy/setup-ssl.sh" "${ssl_args[@]}"

install -d -o root -g root -m 0700 "$ETC_DIR"
site_tmp="$SITE_ENV.tmp.$$"
{
    printf "MESHWAY_DOMAIN='%s'\n" "$domain"
    printf "MESHWAY_WEB_PORT='%s'\n" "$port"
} > "$site_tmp"
chmod 0600 "$site_tmp"
mv -f "$site_tmp" "$SITE_ENV"

# Phase 2: packages required by the Meshway services.
if (( skip_packages == 0 )); then
    phase2=()
    add_package() {
        local pkg=$1 existing
        for existing in "${phase2[@]:-}"; do
            [[ $existing == "$pkg" ]] && return 0
        done
        phase2+=("$pkg")
    }
    command -v nginx >/dev/null 2>&1 || add_package nginx
    command -v nft >/dev/null 2>&1 || add_package nftables
    command -v ss >/dev/null 2>&1 || add_package iproute2
    command -v resolvectl >/dev/null 2>&1 || add_package systemd-resolved
    if (( ${#phase2[@]} > 0 )); then
        install_packages "${phase2[@]}"
    fi
fi

MESHWAY_SOURCE_DIR="$SOURCE_DIR" \
MESHWAY_BINARY_DIR="$binary_dir" \
MESHWAY_DOMAIN="$domain" \
MESHWAY_WEB_PORT="$port" \
MESHWAY_ETC_DIR="$ETC_DIR" \
bash "$SOURCE_DIR/deploy/install.sh"
