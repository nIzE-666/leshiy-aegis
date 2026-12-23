# =============================================================================
# Leshiy-AEGIS Self-Steal Nginx Configuration Template
# =============================================================================
# Rendered by `setup-self-steal.sh` -> /etc/nginx/conf.d/leshiy-self-steal.conf
#
# Security & Anti-DPI Properties (2026 threat model):
#   1. Loopback-only binding (127.0.0.1:{{BIND_PORT}} / [::1]:{{BIND_PORT}}):
#      Never binds external :443 (owned by Leshiy) and never exposes admin ports.
#   2. Multi-subdomain SNI pool (4+ own subdomains under one SAN/wildcard cert):
#      Eliminates ASN<->SNI mismatch, dest IP leaks, and third-party donor WAFs.
#   3. Strict TLS 1.3 + HTTP/2 (ALPN h2) + X25519 curve matching REALITY specs.
#      (OCSP stapling omitted: Let's Encrypt retired OCSP responders in 2025.)
#   4. Anti-probing default_server: rejects unknown SNI / bare-IP TLS handshakes
#      so active scanners cannot enumerate the certificate's SAN list.
#   5. Zero proxy/backend fingerprint leakage (`server_tokens off`, no Via /
#      X-Forwarded-* / X-Powered-By headers, autoindex off, dotfiles denied).
#   6. Loopback HTTP masquerade origin (127.0.0.1:{{HTTP_MASQ_PORT}}) so Leshiy
#      QUIC/HTTP-3 `masquerade_origin` serves the exact same cover site as TCP.
# =============================================================================

# --- Catch-all: reject bare-IP or unlisted SNI handshakes --------------------
server {
    listen 127.0.0.1:{{BIND_PORT}} ssl {{HTTP2_LISTEN_OPT}}default_server;
    listen [::1]:{{BIND_PORT}} ssl {{HTTP2_LISTEN_OPT}}default_server;
    {{HTTP2_DIRECTIVE}}
    server_name _;
    server_tokens off;
    {{DEFAULT_SERVER_REJECT}}
}

# --- Subdomain 1: CDN / Static Distribution Cover ----------------------------
server {
    listen 127.0.0.1:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    listen [::1]:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    {{HTTP2_DIRECTIVE}}
    server_name {{CDN_DOMAIN}};

    server_tokens off;
    autoindex off;

    ssl_certificate     {{CERT_PATH}};
    ssl_certificate_key {{KEY_PATH}};
    ssl_protocols       TLSv1.3;
    ssl_ecdh_curve      X25519:secp384r1:secp256r1;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:AEGIS_SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    root {{WEBROOT_BASE}}/cdn;
    index index.html;

    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location ~ /\.(?!well-known) { deny all; }
    location ~* ^/(admin|metrics|nginx_status|server-status|debug) { return 404; }

    location /assets/ {
        limit_except GET HEAD { deny all; }
        expires 365d;
        try_files $uri =404;
    }

    location / {
        limit_except GET HEAD { deny all; }
        expires 5m;
        try_files $uri $uri/ =404;
    }
}

# --- Subdomain 2: Static Documentation / Mirror Cover ------------------------
server {
    listen 127.0.0.1:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    listen [::1]:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    {{HTTP2_DIRECTIVE}}
    server_name {{STATIC_DOMAIN}};

    server_tokens off;
    autoindex off;

    ssl_certificate     {{CERT_PATH}};
    ssl_certificate_key {{KEY_PATH}};
    ssl_protocols       TLSv1.3;
    ssl_ecdh_curve      X25519:secp384r1:secp256r1;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:AEGIS_SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    root {{WEBROOT_BASE}}/static;
    index index.html;

    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location ~ /\.(?!well-known) { deny all; }
    location ~* ^/(admin|metrics|nginx_status|server-status|debug) { return 404; }

    location /assets/ {
        limit_except GET HEAD { deny all; }
        expires 365d;
        try_files $uri =404;
    }

    location / {
        limit_except GET HEAD { deny all; }
        expires 10m;
        try_files $uri $uri/ =404;
    }
}

# --- Subdomain 3: JSON Edge API Gateway Cover --------------------------------
server {
    listen 127.0.0.1:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    listen [::1]:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    {{HTTP2_DIRECTIVE}}
    server_name {{API_DOMAIN}};

    server_tokens off;
    autoindex off;

    ssl_certificate     {{CERT_PATH}};
    ssl_certificate_key {{KEY_PATH}};
    ssl_protocols       TLSv1.3;
    ssl_ecdh_curve      X25519:secp384r1:secp256r1;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:AEGIS_SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Cache-Control "no-store" always;

    default_type application/json;
    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location = / {
        limit_except GET HEAD { deny all; }
        return 200 '{"service":"edge-gateway","status":"ok","api_version":"v1"}\n';
    }

    location = /v1/health {
        limit_except GET HEAD { deny all; }
        return 200 '{"status":"healthy"}\n';
    }

    location = /v1/status {
        limit_except GET HEAD { deny all; }
        return 200 '{"status":"operational","components":{"cdn":"ok","assets":"ok"}}\n';
    }

    location / {
        return 404 '{"error":"not_found","message":"endpoint does not exist"}\n';
    }
}

# --- Subdomain 4: Brand & UI Assets Bundle Cover -----------------------------
server {
    listen 127.0.0.1:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    listen [::1]:{{BIND_PORT}} ssl{{HTTP2_LISTEN_SUFFIX}};
    {{HTTP2_DIRECTIVE}}
    server_name {{ASSETS_DOMAIN}};

    server_tokens off;
    autoindex off;

    ssl_certificate     {{CERT_PATH}};
    ssl_certificate_key {{KEY_PATH}};
    ssl_protocols       TLSv1.3;
    ssl_ecdh_curve      X25519:secp384r1:secp256r1;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:AEGIS_SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    root {{WEBROOT_BASE}}/assets;
    index index.html;

    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location ~ /\.(?!well-known) { deny all; }
    location ~* ^/(admin|metrics|nginx_status|server-status|debug) { return 404; }

    location /assets/ {
        limit_except GET HEAD { deny all; }
        expires 365d;
        try_files $uri =404;
    }

    location / {
        limit_except GET HEAD { deny all; }
        expires 10m;
        try_files $uri $uri/ =404;
    }
}

{{EXTRA_DOMAINS_BLOCKS}}

# --- Loopback HTTP Masquerade Origin for Leshiy QUIC/HTTP-3 ------------------
# Point `masquerade_origin = "127.0.0.1:{{HTTP_MASQ_PORT}}"` in server.toml so
# HTTP/3 and TCP REALITY probers receive the exact same cover website.
server {
    listen 127.0.0.1:{{HTTP_MASQ_PORT}};
    listen [::1]:{{HTTP_MASQ_PORT}};
    server_name {{ALL_DOMAINS}} _;

    server_tokens off;
    autoindex off;

    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    root {{WEBROOT_BASE}}/cdn;
    index index.html;

    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location ~ /\.(?!well-known) { deny all; }

    location / {
        limit_except GET HEAD { deny all; }
        try_files $uri $uri/ =404;
    }
}

{{ACME_SERVER_BLOCK}}
