"""Persist the conservative learning strategy from mitmproxy's TLS passthrough example."""

import json
import logging
from pathlib import Path
from tempfile import TemporaryDirectory

from mitmproxy import ctx, tls
from mitmproxy.net.check import is_valid_host
from mitmproxy.proxy.layers.quic import QuicTlsData


logger = logging.getLogger(__name__)


def normalize_host(host):
    if isinstance(host, str) and is_valid_host(host):
        return host.encode("idna").decode("ascii").rstrip(".").lower()
    return None


def destination(sni, server):
    address = server.address or server.peername
    return normalize_host(sni or (address[0] if address else None))


class TlsPassthrough:
    def __init__(self):
        self.hosts = set()

    def load(self, loader):
        loader.add_option(
            "tls_passthrough_reset", int, 0, "Change this value to clear learned passthrough hosts."
        )

    def running(self):
        self.path = Path(ctx.options.confdir) / "tls_passthrough.json"
        self.reset = ctx.options.tls_passthrough_reset
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
            if (
                not isinstance(state, dict)
                or type(state.get("reset")) is not int
                or not isinstance(state.get("hosts"), list)
            ):
                raise ValueError("Invalid learned host state")
            if state["reset"] == self.reset:
                self.hosts = {host for value in state["hosts"] if (host := normalize_host(value))}
            elif self.save():
                logger.info("Cleared the learned TLS passthrough hosts.")
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            logger.warning("Could not read learned TLS passthrough hosts; starting with an empty list.")
        logger.info("Automatic TLS passthrough is active (%d learned hosts).", len(self.hosts))

    def save(self):
        try:
            with TemporaryDirectory(dir=self.path.parent) as temporary:
                state = Path(temporary) / self.path.name
                state.write_text(
                    json.dumps({"reset": self.reset, "hosts": sorted(self.hosts)}) + "\n",
                    encoding="utf-8",
                )
                state.replace(self.path)
        except OSError:
            logger.warning("Could not persist learned TLS passthrough hosts.")
            return False
        return True

    def tls_clienthello(self, data: tls.ClientHelloData):
        host = destination(data.client_hello.sni, data.context.server)
        if host in self.hosts:
            data.context.ha_record_passthrough = True
            data.ignore_connection = True

    def tls_failed_client(self, data: tls.TlsData | QuicTlsData):
        host = destination(data.conn.sni, data.context.server)
        if host and host not in self.hosts:
            self.hosts.add(host)
            self.save()
            client = data.context.client.peername
            logger.info(
                "Learned TLS passthrough for %s after a client handshake failure (client %s, SNI %s).",
                host, client, normalize_host(data.conn.sni) or "none",
            )

    def tls_failed_server(self, data: tls.TlsData | QuicTlsData):
        error = data.conn.error or ""
        if not error.startswith("Certificate verify failed"):
            return
        logger.warning(
            "Upstream certificate verification failed for client %s, SNI %s, server %s: %s",
            data.context.client.peername, normalize_host(data.conn.sni) or "none",
            data.context.server.address, error,
        )


addons = [TlsPassthrough()]
