FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /aegrail-gate ./cmd/aegrail-gate

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates && addgroup -g 10001 aegrail-gate && adduser -D -u 10001 -G aegrail-gate aegrail-gate && mkdir -p /var/lib/aegrail-gate && chown aegrail-gate:aegrail-gate /var/lib/aegrail-gate
COPY --from=build /aegrail-gate /usr/local/bin/aegrail-gate
COPY licenses /usr/share/licenses/aegrail-gate
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["nc", "-z", "127.0.0.1", "8080"]
ENTRYPOINT ["/usr/local/bin/aegrail-gate"]
