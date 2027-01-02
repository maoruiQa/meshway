#!/bin/bash
# Shared helpers for Meshway's shell deployment scripts.

mw_read_env_value() {
    local file=$1 key=$2
    [[ -r $file ]] || return 0
    sed -n "s/^${key}='\([^']*\)'\$/\1/p" "$file" | tail -n 1
}

mw_valid_domain() {
    [[ ${1:-} =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]
}

mw_valid_port() {
    local port=${1:-}
    [[ $port =~ ^[0-9]+$ ]] || return 1
    port=$((10#$port))
    (( port >= 1 && port <= 65535 ))
}

mw_valid_path() {
    [[ ${1:-} =~ ^/[A-Za-z0-9._/-]+$ ]]
}

# Checks that CERT is currently valid for DOMAIN for at least 24 hours and
# that KEY matches CERT.
mw_check_cert() {
    local domain=$1 cert=$2 key=$3 cert_pub key_pub
    [[ -r $cert && -r $key ]] || return 1
    openssl x509 -in "$cert" -checkend 86400 -noout >/dev/null 2>&1 || return 1
    openssl x509 -in "$cert" -checkhost "$domain" -noout 2>/dev/null | grep -qF 'does match' || return 1
    cert_pub=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null) || return 1
    key_pub=$(openssl pkey -in "$key" -pubout 2>/dev/null) || return 1
    [[ -n $cert_pub && $cert_pub == "$key_pub" ]]
}

mw_cert_problem() {
    local domain=$1 cert=$2 key=$3 cert_pub key_pub
    [[ -r $cert ]] || { printf '证书文件不存在或不可读: %s' "$cert"; return 0; }
    [[ -r $key ]] || { printf '私钥文件不存在或不可读: %s' "$key"; return 0; }
    if ! openssl x509 -in "$cert" -checkend 86400 -noout >/dev/null 2>&1; then
        printf '证书已过期或将在 24 小时内过期'
        return 0
    fi
    if ! openssl x509 -in "$cert" -checkhost "$domain" -noout 2>/dev/null | grep -qF 'does match'; then
        printf '证书不包含域名 %s' "$domain"
        return 0
    fi
    cert_pub=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null || true)
    key_pub=$(openssl pkey -in "$key" -pubout 2>/dev/null || true)
    if [[ -z $cert_pub || $cert_pub != "$key_pub" ]]; then
        printf '私钥与证书不匹配或不是有效密钥'
        return 0
    fi
    printf '证书无效'
}

mw_cert_not_after() {
    openssl x509 -in "$1" -noout -enddate 2>/dev/null | sed -n 's/^notAfter=//p'
}

mw_port_in_use() {
    local port=$1
    command -v ss >/dev/null 2>&1 || return 1
    ss -Hlnpt 2>/dev/null | awk -v pattern=":${port}$" '$4 ~ pattern { found = 1 } END { exit !found }'
}
