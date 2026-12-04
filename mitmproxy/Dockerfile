FROM mitmproxy/mitmproxy:12.3.1

ENV PYTHONUNBUFFERED=1
COPY run.py /usr/local/bin/ha-mitmproxy
COPY tls_passthrough.py /usr/local/share/ha-mitmproxy/tls_passthrough.py
EXPOSE 8080/tcp 8081/tcp 51820/udp
ENTRYPOINT ["python3", "/usr/local/bin/ha-mitmproxy"]
CMD []
