# syntax=docker/dockerfile:1
# libcoraza is a Go shared library loaded after fork and needs glibc's dynamic TLS support.
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS nginx-build
ENV GOTOOLCHAIN=local GOWORK=off
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential libssl-dev libpcre2-dev zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

ADD --checksum=sha256:ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039 https://nginx.org/download/nginx-1.30.9.tar.gz /tmp/nginx.tar.gz
ADD --checksum=sha256:85614a7fac0409e51e8142465cdddcaf9c9141b9adce43f744948a109967264c https://codeload.github.com/corazawaf/coraza-nginx/tar.gz/cadfea4debffbdf8f452d81edd094069d8ff3f3f /tmp/coraza-nginx.tar.gz
ADD --checksum=sha256:e8aeca2cd5ce9b7ace2d4ad5ed15302bfd48381e50a007c38373b9b8eceacbbc https://codeload.github.com/corazawaf/libcoraza/tar.gz/2373441ac3535b2eb64d085c31bf4ca794655a87 /tmp/libcoraza.tar.gz
RUN mkdir -p /build/nginx /build/coraza-nginx /build/libcoraza && \
    tar -xzf /tmp/nginx.tar.gz -C /build/nginx --strip-components=1 && \
    tar -xzf /tmp/coraza-nginx.tar.gz -C /build/coraza-nginx --strip-components=1 && \
    tar -xzf /tmp/libcoraza.tar.gz -C /build/libcoraza --strip-components=1

WORKDIR /build/libcoraza
COPY internal/nativeaudit/*.go /build/libcoraza/internal/nativeaudit/
RUN set -e; \
    printf 'package main\n\nimport _ "github.com/corazawaf/libcoraza/internal/nativeaudit"\n' > libcoraza/aegrail_audit.go; \
    go mod download && go mod verify && \
    test "$(go list -m -f '{{.Version}}' github.com/corazawaf/coraza/v3)" = v3.8.1 && \
    CGO_ENABLED=1 go build -mod=readonly -buildvcs=false -trimpath -buildmode=c-shared \
        -o /usr/local/lib/libcoraza.so ./libcoraza && \
    install -D -m 0644 /usr/local/lib/libcoraza.h /usr/local/include/coraza/coraza.h && \
    for module in golang.org/x/exp golang.org/x/net golang.org/x/text google.golang.org/protobuf; do \
        source="$(go list -m -f '{{.Dir}}' "$module")"; \
        version="$(go list -m -f '{{.Version}}' "$module")"; \
        destination="/libcoraza-licenses/$module@$version"; \
        install -D -m 0644 "$source/LICENSE" "$destination/LICENSE"; \
        if [ -f "$source/PATENTS" ]; then install -m 0644 "$source/PATENTS" "$destination/PATENTS"; fi; \
    done

WORKDIR /build/nginx
RUN ./configure \
      --prefix=/etc/nginx \
      --sbin-path=/usr/sbin/nginx \
      --modules-path=/usr/lib/nginx/modules \
      --conf-path=/etc/nginx/nginx.conf \
      --error-log-path=/dev/stderr \
      --http-log-path=/dev/stdout \
      --pid-path=/tmp/nginx.pid \
      --lock-path=/tmp/nginx.lock \
      --http-client-body-temp-path=/tmp/client_body_temp \
      --http-proxy-temp-path=/tmp/proxy_temp \
      --http-fastcgi-temp-path=/tmp/fastcgi_temp \
      --http-uwsgi-temp-path=/tmp/uwsgi_temp \
      --http-scgi-temp-path=/tmp/scgi_temp \
      --with-cc-opt="-Wno-unused-function" \
      --with-compat --with-http_ssl_module --with-http_v2_module \
      --add-dynamic-module=/build/coraza-nginx && \
    make -j "$(getconf _NPROCESSORS_ONLN)" && \
    strip objs/nginx objs/ngx_http_coraza_module.so

FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS helper-build
ENV GOTOOLCHAIN=local GOWORK=off
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" \
        -o /usr/local/bin/aegrail-nginx ./cmd/aegrail-nginx && \
    /usr/local/bin/aegrail-nginx bundle -out /etc/aegrail-gate/rules

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS nginx-runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libpcre2-8-0 libssl3t64 zlib1g && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 aegrail-gate && \
    useradd --uid 10001 --gid 10001 --no-create-home aegrail-gate && \
    install -d -o 10001 -g 10001 /var/lib/aegrail-gate /var/lib/aegrail-gate/native
COPY --from=nginx-build /build/nginx/objs/nginx /usr/sbin/nginx
COPY --from=nginx-build /build/nginx/objs/ngx_http_coraza_module.so /usr/lib/nginx/modules/
COPY --from=nginx-build /build/nginx/conf/mime.types /etc/nginx/
COPY --from=nginx-build /usr/local/lib/libcoraza.so /usr/local/lib/
RUN ldconfig
COPY --from=nginx-build /build/nginx/LICENSE /usr/share/licenses/aegrail-gate/Nginx-LICENSE
COPY --from=nginx-build /build/coraza-nginx/LICENSE /usr/share/licenses/aegrail-gate/Coraza-Nginx-LICENSE
COPY --from=nginx-build /build/libcoraza/LICENSE /usr/share/licenses/aegrail-gate/libcoraza-LICENSE
COPY --from=nginx-build /build/libcoraza/AUTHORS /usr/share/licenses/aegrail-gate/libcoraza-AUTHORS
COPY --from=nginx-build /libcoraza-licenses /usr/share/licenses/aegrail-gate/libcoraza-dependencies/
COPY licenses /usr/share/licenses/aegrail-gate
USER 10001:10001
RUN --mount=type=bind,source=native/nginx/build.nginx.conf,target=/tmp/nginx-build.conf \
    /usr/sbin/nginx -t -c /tmp/nginx-build.conf

FROM nginx-runtime
COPY --from=helper-build /usr/local/bin/aegrail-nginx /usr/local/bin/
COPY --from=helper-build /etc/aegrail-gate/rules /etc/aegrail-gate/rules
COPY native/nginx/nginx.conf native/nginx/protected-site.conf native/nginx/protected-proxy.conf /etc/nginx/
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/bin/sh", "-c", "test -s /tmp/aegrail-nginx.pid && kill -0 $(cat /tmp/aegrail-nginx.pid)"]
CMD ["/usr/local/bin/aegrail-nginx", "serve", "-site", "localhost"]
