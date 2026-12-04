FROM ghcr.io/rennerdo30/bifrost-server:a88fb5f47c4568a36fbbb53ac1eca92a6b8294a2@sha256:7b55882bd9b38bf2159cc132579d071841a5945308334f3b491ae20594080180

USER root
RUN apk add --no-cache python3 py3-bcrypt py3-yaml
ENV PYTHONUNBUFFERED=1
COPY run.py /usr/local/bin/ha-bifrost
EXPOSE 7082/tcp
HEALTHCHECK --interval=5s --timeout=3s --start-period=2s \
  CMD wget -q -O /dev/null http://127.0.0.1:7082/ || exit 1
ENTRYPOINT ["python3", "/usr/local/bin/ha-bifrost"]
CMD []
