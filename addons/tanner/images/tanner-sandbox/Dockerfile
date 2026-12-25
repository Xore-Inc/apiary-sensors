FROM busybox:1.38@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4 AS command_rootfs

FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:1516bc1944a50c0ab95539e1dfdaef48174a90f905c3e0064b51f64d19787d78 AS template_rootfs
RUN apk add --no-cache python3 py3-jinja2 py3-mako py3-tornado

FROM ghcr.io/xore-inc/base-docker:29.10.2-dind@sha256:11a6b25685abc964a55a6982019c6fc3415f0057c4c474b683e1aee70164e08a

# Seed both emulator images: the engine imports them at every start.
COPY --from=command_rootfs / /seed/command-rootfs/
COPY --from=template_rootfs / /seed/template-rootfs/

# This image is the root file system of the emulator VM (ops/emulator-vm in APIARY).
RUN apk add --no-cache socat
COPY --chmod=755 guest/start /usr/local/bin/tanner-sandbox-guest
COPY --chmod=755 guest/accept /usr/local/bin/tanner-sandbox-accept
COPY --chmod=755 guest/initramfs-init /usr/local/share/tanner-sandbox/initramfs-init

ENTRYPOINT ["/usr/local/bin/tanner-sandbox-guest"]
