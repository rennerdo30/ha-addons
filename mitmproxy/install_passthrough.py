"""Install the metadata relay and WireGuard connection logging in mitmproxy 12.3.1."""

import shutil
from importlib.metadata import distribution
from pathlib import Path


package = distribution("mitmproxy")
if package.version != "12.3.1":
    raise RuntimeError("Review the passthrough hooks before changing the mitmproxy version.")
root = Path(package.locate_file("mitmproxy"))
shutil.copyfile(Path(__file__).with_name("passthrough_flows.py"), root / "ha_passthrough.py")


def replace(source, before, after):
    path = root / source
    code = path.read_text(encoding="utf-8")
    if code.count(before) != 1:
        raise RuntimeError(f"The 12.3.1 passthrough hook has changed in {source}.")
    path.write_text(code.replace(before, after), encoding="utf-8")


replace(
    "addons/next_layer.py",
    """        if self._ignore_connection(context, data_client, data_server):
            return (
                layers.TCPLayer(context, ignore=not ctx.options.show_ignored_hosts)
                if tcp_based
                else layers.UDPLayer(context, ignore=not ctx.options.show_ignored_hosts)
            )""",
    """        if self._ignore_connection(context, data_client, data_server):
            from mitmproxy.ha_passthrough import raw_layer

            host = None
            if context.server.address:
                hello = self._get_client_hello(context, data_client)
                if hello and hello.sni:
                    context.client.sni = hello.sni
                host = context.client.sni or self._get_host_header(context, data_client, data_server)
            return raw_layer(context, host=host)""",
)
replace(
    "proxy/layers/tls.py",
    """            if self.is_dtls:
                self.child_layer = udp.UDPLayer(self.context, ignore=True)
            else:
                self.child_layer = tcp.TCPLayer(self.context, ignore=True)""",
    """            if getattr(self.context, "ha_record_passthrough", False):
                from mitmproxy.ha_passthrough import raw_layer

                self.child_layer = raw_layer(self.context)
            elif self.is_dtls:
                self.child_layer = udp.UDPLayer(self.context, ignore=True)
            else:
                self.child_layer = tcp.TCPLayer(self.context, ignore=True)""",
)
replace(
    "proxy/layers/quic/_stream_layers.py",
    "            replacement_layer = UDPLayer(self.context, ignore=True)",
    """            if getattr(self.context, "ha_record_passthrough", False):
                from mitmproxy.ha_passthrough import raw_layer

                # Keep the tunnel layers in place until the ClientHello hook returns.
                # Their event queue delivers the pending Start and datagrams to the
                # relay and preserves the replies to its blocking UDP hooks.
                self.child_layer = raw_layer(self.context)
                for datagram in self.handshake_datagram_buf:
                    yield from self.event_to_child(
                        events.DataReceived(self.context.client, datagram)
                    )
                self.handshake_datagram_buf.clear()
                return True, None
            replacement_layer = UDPLayer(self.context, ignore=True)""",
)
replace(
    "proxy/server.py",
    '        self.log("client connect")',
    '''        if isinstance(self.client.proxy_mode, mode_specs.WireGuardMode):
            protocol = self.client.transport_protocol.upper()
            address = human.format_address(self.layer.context.server.address)
            self.log(f"client connect ({protocol} to {address})")
        else:
            self.log("client connect")''',
)
