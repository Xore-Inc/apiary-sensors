FROM ghcr.io/xore-inc/base-golang:1.27-alpine@sha256:70318abd95aac5fd9f24cc7dd7a7c72b400cdada7b8c750cd3088be61d285707 AS build
WORKDIR /src
COPY go.mod .
COPY *.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /coap .

FROM scratch
COPY --from=build /coap /coap
USER 65534:65534
EXPOSE 5683/udp
ENTRYPOINT ["/coap"]
