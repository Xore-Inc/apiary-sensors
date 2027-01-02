FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:a6c280c8b8565cfc44e31460eb4ffe0c0148175389933d3489dfce949a0cc50c AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /ipp-printer .

FROM scratch
COPY --from=build /ipp-printer /ipp-printer
USER 65534:65534
EXPOSE 631
ENTRYPOINT ["/ipp-printer"]
