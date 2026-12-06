FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -o /mock main.go
FROM scratch
COPY --from=build /mock /mock
USER 10001:10001
ENTRYPOINT ["/mock"]
