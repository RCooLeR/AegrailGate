FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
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
ENTRYPOINT ["/usr/local/bin/aegrail-gate"]
