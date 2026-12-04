FROM mitmproxy/mitmproxy:12.3.1

ENV PYTHONUNBUFFERED=1
COPY run.py /usr/local/bin/ha-mitmproxy
COPY tls_passthrough.py /usr/local/share/ha-mitmproxy/tls_passthrough.py
COPY install_passthrough.py passthrough_flows.py /tmp/ha-mitmproxy/
RUN python3 /tmp/ha-mitmproxy/install_passthrough.py && rm -r /tmp/ha-mitmproxy
EXPOSE 8080/tcp 8081/tcp 51820/udp
ENTRYPOINT ["python3", "/usr/local/bin/ha-mitmproxy"]
CMD []
