FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:f8a78bed8dd70c18bfb7147d906a13b8089868a2a3241e5a8c6ee8e69044dc98 AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /endlessh-honeypot .

FROM scratch
COPY --from=build /endlessh-honeypot /endlessh-honeypot
USER 65534:65534
EXPOSE 2222
ENTRYPOINT ["/endlessh-honeypot"]
