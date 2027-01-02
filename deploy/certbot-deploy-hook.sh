#!/bin/bash
# Certbot deploy hook: make Meshway nginx and relay pick up a renewed certificate.
set -euo pipefail

TLS_ENV=/etc/meshway/tls.env
if [[ -r $TLS_ENV ]]; then
    MESHWAY_TLS_CERT=$(sed -n "s/^MESHWAY_TLS_CERT='\([^']*\)'\$/\1/p" "$TLS_ENV" | tail -n 1)
fi

if [[ -n ${MESHWAY_TLS_CERT:-} && -n ${RENEWED_LINEAGE:-} ]]; then
    if [[ $RENEWED_LINEAGE != "$(dirname "$MESHWAY_TLS_CERT")" ]]; then
        exit 0
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl try-reload-or-restart meshway-web.service >/dev/null 2>&1 || true
    systemctl try-restart meshway-relay.service >/dev/null 2>&1 || true
fi
