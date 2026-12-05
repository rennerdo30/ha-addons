FROM cloudflare/mesh@sha256:19d8a76ab667c14e399266fe301081f6913fefa0e40b35b2adc58452878ed365 AS launcher
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl dbus gnupg iproute2 python3 socat \
    && curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg -o /tmp/cloudflare-signing-key.asc \
    && gpg --batch --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg /tmp/cloudflare-signing-key.asc \
    && echo 'deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ trixie main' > /etc/apt/sources.list.d/cloudflare-client.list \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cloudflare-mesh=2026.9.3927.0 \
    && rm -f /tmp/cloudflare-signing-key.asc \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/cloudflare-warp \
    && rmdir /var/lib/cloudflare-warp \
    && ln -s /data/cloudflare-warp /var/lib/cloudflare-warp
COPY --from=launcher /entrypoint /entrypoint
RUN install -d -m 0755 /run/dbus
ENV PYTHONUNBUFFERED=1
COPY run.py /usr/local/bin/ha-cloudflare-mesh
ENTRYPOINT ["python3", "/usr/local/bin/ha-cloudflare-mesh"]
CMD []
