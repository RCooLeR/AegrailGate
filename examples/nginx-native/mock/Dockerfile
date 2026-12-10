FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -o /mock main.go
FROM scratch
COPY --from=build /mock /mock
USER 10001:10001
ENTRYPOINT ["/mock"]
