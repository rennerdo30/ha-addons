"""Persist the conservative learning strategy from mitmproxy's TLS passthrough example."""

import json
import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from mitmproxy import connection, ctx, tls
from mitmproxy.net.check import is_valid_host
from mitmproxy.proxy.layers.quic import ClientQuicLayer, QuicTlsData
from mitmproxy.proxy.server_hooks import ServerConnectionHookData


logger = logging.getLogger(__name__)
EARLY_CLOSE_SECONDS = 2.0
EARLY_CLOSE_REASON = "client closed after handshake (likely pinning)"


@dataclass(frozen=True)
class PendingHandshake:
    host: str
    sni: str | None
    started: float


def normalize_host(host):
    if isinstance(host, str) and is_valid_host(host):
        return host.encode("idna").decode("ascii").rstrip(".").lower()
    return None


def destination(sni, server):
    address = server.address or server.peername
    return normalize_host(sni) or normalize_host(address[0] if address else None)


def failure_reason(error):
    if not error:
        return "unknown error"
    if "Cannot parse ClientHello" in error:
        return "Cannot parse ClientHello"
    return " ".join(error.split())[:300]


class TlsPassthrough:
    def __init__(self):
        self.hosts = set()
        self.failures = Counter()
        self.pending_handshakes: dict[str, PendingHandshake] = {}
        self.hosts_with_application_data: set[str] = set()
        self.hosts_learned_on_early_close: set[str] = set()
        self.early_closes: Counter[str] = Counter()

    def load(self, loader):
        loader.add_option(
            "ha_tls_passthrough_auto", bool, True, "Learn destinations after TLS handshake failures or early closes."
        )
        loader.add_option(
            "tls_passthrough_reset", int, 0, "Change this value to clear learned passthrough hosts."
        )

    def running(self):
        self.auto = ctx.options.ha_tls_passthrough_auto
        if not self.auto:
            return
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
        client, server = data.context.client, data.context.server
        sni = data.client_hello.sni
        host = destination(sni, server)
        if client.transport_protocol == "udp" and isinstance(data.context.layers[-1], ClientQuicLayer):
            logger.info(
                "QUIC ClientHello from %s to %s (SNI %s).",
                client.peername, server.address, normalize_host(sni) or "none",
            )
        if self.auto and host in self.hosts:
            data.context.ha_record_passthrough = True
            data.ignore_connection = True

    def tls_established_client(self, data: tls.TlsData | QuicTlsData):
        client, server = data.context.client, data.context.server
        sni = normalize_host(client.sni)
        if client.proxy_mode.type_name == "wireguard":
            logger.info(
                "Client handshake completed from %s to %s (%s, SNI %s).",
                client.peername, server.address, client.tls_version or "TLS",
                sni or "none",
            )
        if self.auto and client.transport_protocol == "tcp":
            if host := destination(sni, server):
                self.pending_handshakes[client.id] = PendingHandshake(host, sni, monotonic())

    def ha_tls_client_data(self, client: connection.Client):
        if handshake := self.pending_handshakes.pop(client.id, None):
            host = handshake.host
            self.hosts_with_application_data.add(host)
            if host in self.hosts_learned_on_early_close:
                # A concurrent intercepted connection carried application data.
                self.hosts_learned_on_early_close.remove(host)
                self.hosts.remove(host)
                self.save()
                logger.info("Resumed TLS interception for %s after receiving decrypted client data.", host)

    def ha_tls_client_peer_closed(self, client: connection.Client):
        handshake = self.pending_handshakes.pop(client.id, None)
        if handshake is None:
            return
        duration = monotonic() - handshake.started
        if duration > EARLY_CLOSE_SECONDS:
            return

        host, sni = handshake.host, handshake.sni
        previously_used = host in self.hosts_with_application_data
        self.early_closes[host] += 1
        logger.info(
            "Early TLS close #%d for %s (client %s, SNI %s, %.0f ms): %s%s.",
            self.early_closes[host], host, client.peername, sni or "none", duration * 1000,
            EARLY_CLOSE_REASON,
            "; kept interception because decrypted client data was previously seen" if previously_used else "",
        )
        if not previously_used:
            self.learn(host, EARLY_CLOSE_REASON, client, sni, early_close=True)

    def client_disconnected(self, client: connection.Client):
        self.pending_handshakes.pop(client.id, None)

    def log_failure(self, kind, sni, client, server, error):
        host = destination(sni, server)
        self.failures[kind] += 1
        logger.warning(
            "Connection failure #%d (%s) for client %s, destination %s, SNI %s, server %s: %s",
            self.failures[kind], kind, client.peername, host or "unknown",
            normalize_host(sni) or "none", server.address, failure_reason(error),
        )
        return host

    def learn(self, host, reason, client, sni, *, early_close=False):
        if not early_close:
            self.hosts_learned_on_early_close.discard(host)
        if self.auto and host and host not in self.hosts:
            self.hosts.add(host)
            if early_close:
                self.hosts_learned_on_early_close.add(host)
            self.save()
            logger.info(
                "Learned TLS passthrough for %s because %s (client %s, SNI %s).",
                host, reason, client.peername, normalize_host(sni) or "none",
            )

    def tls_failed_client(self, data: tls.TlsData | QuicTlsData):
        client, server = data.context.client, data.context.server
        host = self.log_failure("client TLS", client.sni, client, server, data.conn.error)
        self.learn(host, "the client TLS handshake failed", client, client.sni)

    def tls_failed_server(self, data: tls.TlsData | QuicTlsData):
        client, server = data.context.client, data.context.server
        # The core may fill server.sni from the address. Use the client's actual SNI
        # so learning and the next ClientHello use the same destination key.
        host = self.log_failure("upstream TLS", client.sni, client, server, data.conn.error)
        self.learn(host, "the upstream TLS handshake failed", client, client.sni)

    def server_connect_error(self, data: ServerConnectionHookData):
        self.log_failure("upstream connect", data.client.sni, data.client, data.server, data.server.error)


addons = [TlsPassthrough()]
