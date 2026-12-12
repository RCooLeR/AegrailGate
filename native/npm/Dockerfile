# syntax=docker/dockerfile:1
# Custom Nginx Proxy Manager (2.17.1 / OpenResty 1.31.9.1 on Debian Trixie)
# with AegrailGate's in-process Coraza WAF module and multi-site helper baked in.

FROM golang:1.27.5-trixie AS coraza-build
ENV GOTOOLCHAIN=local GOWORK=off
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential libssl-dev libpcre2-dev zlib1g-dev perl curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

ADD https://openresty.org/download/openresty-1.31.9.1.tar.gz /tmp/openresty.tar.gz
ADD --checksum=sha256:85614a7fac0409e51e8142465cdddcaf9c9141b9adce43f744948a109967264c https://codeload.github.com/corazawaf/coraza-nginx/tar.gz/cadfea4debffbdf8f452d81edd094069d8ff3f3f /tmp/coraza-nginx.tar.gz
ADD --checksum=sha256:e8aeca2cd5ce9b7ace2d4ad5ed15302bfd48381e50a007c38373b9b8eceacbbc https://codeload.github.com/corazawaf/libcoraza/tar.gz/2373441ac3535b2eb64d085c31bf4ca794655a87 /tmp/libcoraza.tar.gz

RUN mkdir -p /build/openresty /build/coraza-nginx /build/libcoraza && \
    tar -xzf /tmp/openresty.tar.gz -C /build/openresty --strip-components=1 && \
    tar -xzf /tmp/coraza-nginx.tar.gz -C /build/coraza-nginx --strip-components=1 && \
    tar -xzf /tmp/libcoraza.tar.gz -C /build/libcoraza --strip-components=1

WORKDIR /build/libcoraza
COPY internal/nativeaudit/*.go /build/libcoraza/internal/nativeaudit/
RUN set -e; \
    printf 'package main\n\nimport _ "github.com/corazawaf/libcoraza/internal/nativeaudit"\n' > libcoraza/aegrail_audit.go; \
    go mod download && go mod verify && \
    CGO_ENABLED=1 go build -mod=readonly -buildvcs=false -trimpath -buildmode=c-shared \
        -o /usr/local/lib/libcoraza.so ./libcoraza && \
    install -D -m 0644 /usr/local/lib/libcoraza.h /usr/local/include/coraza/coraza.h

# Build ngx_http_coraza_module.so against OpenResty 1.31.9.1's embedded nginx-1.31.9
# matching NPM 2.17.1's --with-compat, --with-threads, and HTTP/2+HTTP/3 flags.
WORKDIR /build/openresty/bundle/nginx-1.31.9
RUN ./configure \
      --prefix=/etc/nginx/nginx \
      --sbin-path=/usr/sbin/nginx \
      --modules-path=/usr/lib/nginx/modules \
      --conf-path=/etc/nginx/nginx.conf \
      --with-compat \
      --with-threads \
      --with-http_ssl_module \
      --with-http_v2_module \
      --with-http_v3_module \
      --with-http_realip_module \
      --with-cc-opt="-O2 -Wno-unused-function" \
      --add-dynamic-module=/build/coraza-nginx && \
    make -j "$(getconf _NPROCESSORS_ONLN)" modules && \
    strip objs/ngx_http_coraza_module.so

FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS helper-build
ENV GOTOOLCHAIN=local GOWORK=off
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" \
        -o /usr/local/bin/aegrail-nginx ./cmd/aegrail-nginx && \
    /usr/local/bin/aegrail-nginx bundle -out /etc/aegrail-gate/rules

FROM jc21/nginx-proxy-manager:2.17.1@sha256:d2af7b6fd844a03d20a4db93d0ec78391d66a87d71682ea84865bbb2493ad7de

# Install libcoraza + ABI-matched ngx_http_coraza_module.so + AegrailGate helper & CRS bundle.
COPY --from=coraza-build /usr/local/lib/libcoraza.so /usr/local/lib/libcoraza.so
COPY --from=coraza-build /build/openresty/bundle/nginx-1.31.9/objs/ngx_http_coraza_module.so /usr/lib/nginx/modules/ngx_http_coraza_module.so
COPY --from=helper-build /usr/local/bin/aegrail-nginx /usr/local/bin/aegrail-nginx
COPY --from=helper-build /etc/aegrail-gate/rules /etc/aegrail-gate/rules
RUN ldconfig && mkdir -p /var/lib/aegrail-gate/npm /data/aegrail-gate

# Load Coraza module and enable shared multi-site rules in http context.
COPY --chmod=0644 native/npm/50-coraza.conf /etc/nginx/modules/50-coraza.conf
COPY --chmod=0644 native/npm/00-aegrail-gate.conf /etc/nginx/conf.d/00-aegrail-gate.conf
COPY --chmod=0644 native/npm/aegrail-server-proxy.conf /etc/aegrail-gate/npm-server-proxy.conf
COPY native/npm/errors/ /etc/aegrail-gate/errors/
RUN chmod -R a+rX /etc/aegrail-gate/errors

# Restore real visitor IP from CF-Connecting-IP (Cloudflare Tunnel) with clean
# fallback to $remote_addr on direct LAN requests, without duplicating nginx.conf directives.
RUN sed -i 's/real_ip_header X-Real-IP;/real_ip_header CF-Connecting-IP;/' /etc/nginx/nginx.conf

# Keep NPM's own port 81 Admin UI and default catch-all bypassed from Coraza.
RUN sed -i 's/server_name nginxproxymanager;/server_name nginxproxymanager;\n\tcoraza off;/' /etc/nginx/conf.d/production.conf.template && \
    sed -i 's/server_name localhost-nginx-proxy-manager;/server_name localhost-nginx-proxy-manager;\n\tcoraza off;/' /etc/nginx/conf.d/default.conf && \
    sed -i 's/server_name localhost;/server_name localhost;\n\tcoraza off;/' /etc/nginx/conf.d/default.conf

# Emit origin status + request ID headers from every NPM proxy host.
# Do NOT place access_log inside proxy.conf (which is included inside location /):
# Nginx suppresses server-level access_log (/data/logs/proxy-host-*_access.log)
# whenever a child location block defines its own access_log. The syslog
# access_log is instead ensured at server level via /data/nginx/custom/server_proxy.conf.
RUN printf '\nproxy_hide_header X-Aegrail-Origin-Status;\nadd_header X-Aegrail-Origin-Status $upstream_status always;\nadd_header X-Request-ID $request_id always;\n' >> /etc/nginx/conf.d/include/proxy.conf

# Seed a clean initial detect-only rules.conf and verify OpenResty loads
# ngx_http_coraza_module.so + libcoraza.so cleanly with zero ABI mismatch.
RUN printf 'SecRuleEngine On\nSecAuditEngine Off\n' > /var/lib/aegrail-gate/npm/rules.conf && \
    printf 'user root;\npid /tmp/coraza-build-test.pid;\nerror_log /dev/stderr notice;\nload_module /usr/lib/nginx/modules/ngx_http_coraza_module.so;\nevents {}\nhttp {\n  access_log off;\n  client_body_temp_path /tmp/ct; proxy_temp_path /tmp/pt; fastcgi_temp_path /tmp/ft; uwsgi_temp_path /tmp/ut; scgi_temp_path /tmp/st;\n  coraza on;\n  coraza_rules_file /var/lib/aegrail-gate/npm/rules.conf;\n  server { listen 18080; location / { return 200; } }\n}\n' > /tmp/coraza-build-test.conf && \
    /usr/sbin/nginx -t -c /tmp/coraza-build-test.conf && \
    rm -rf /tmp/coraza-build-test.conf /tmp/coraza-build-test.pid /tmp/ct /tmp/pt /tmp/ft /tmp/ut /tmp/st

# Register aegrail-gate as an s6-overlay longrun service starting before nginx reloads.
RUN mkdir -p /etc/s6-overlay/s6-rc.d/aegrail-gate/dependencies.d && \
    printf 'longrun\n' > /etc/s6-overlay/s6-rc.d/aegrail-gate/type && \
    touch /etc/s6-overlay/s6-rc.d/aegrail-gate/dependencies.d/prepare && \
    touch /etc/s6-overlay/s6-rc.d/user/contents.d/aegrail-gate
COPY native/npm/aegrail-gate-run /etc/s6-overlay/s6-rc.d/aegrail-gate/run
RUN chmod 0755 /etc/s6-overlay/s6-rc.d/aegrail-gate/run && \
    sed -i 's/\r$//' /etc/s6-overlay/s6-rc.d/aegrail-gate/run

EXPOSE 9090
