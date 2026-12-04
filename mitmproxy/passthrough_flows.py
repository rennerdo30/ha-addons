"""Record the shape of an encrypted stream without retaining its messages."""

from collections import OrderedDict, deque
from time import monotonic, time

from mitmproxy import ctx
from mitmproxy.proxy import commands, events
from mitmproxy.proxy.layers.tcp import TCPLayer, TcpMessageInjected
from mitmproxy.proxy.layers.udp import UDPLayer, UdpMessageInjected


METADATA_KEY = "ha_tls_passthrough"
COMPLETED_LIMIT = 500
HOST_LIMIT = 2048
completed = deque()
host_hits = OrderedDict()


def count_hit(host):
    hits = host_hits.pop(host, 0) + 1
    host_hits[host] = hits
    if len(host_hits) > HOST_LIMIT:
        host_hits.popitem(last=False)
    return hits


def raw_layer(context, host=None):
    address = context.server.address or context.server.peername
    host = host or context.client.sni or (address[0] if address else "unknown")
    host = host[:255].rstrip(".").lower()
    kind = MetadataUDP if context.client.transport_protocol == "udp" else MetadataTCP
    return kind(context, host)


class MetadataRelay:
    def __init__(self, context, host):
        super().__init__(context)
        self.view = ctx.master.addons.get("view")
        self.next_update = 0
        self.summary = {
            "host": host,
            "host_hits": count_hit(host),
            "bytes_from_client": 0,
            "bytes_from_server": 0,
            "chunks": 0,
            "timestamp_start": context.client.timestamp_start,
            "timestamp_last": None,
            "timestamp_end": None,
        }
        self.flow.metadata[METADATA_KEY] = self.summary
        self.refresh()

    def refresh(self):
        summary = self.summary
        self.flow.comment = (
            f"Passthrough: {summary['host']} · "
            f"{summary['bytes_from_client']} B sent / {summary['bytes_from_server']} B received · "
            f"host hit {summary['host_hits']}"
        )
        if self.view is not None:
            self.view.update([self.flow])

    def start(self, event):
        yield from super().start(event)
        if self.flow.error is not None:
            self.finish()

    _handle_event = start

    def relay_messages(self, event):
        if isinstance(event, events.DataReceived):
            from_client = event.connection == self.context.client
            key = "bytes_from_client" if from_client else "bytes_from_server"
            self.summary[key] += len(event.data)
            self.summary["chunks"] += 1
            self.summary["timestamp_last"] = time()
            peer = self.context.server if from_client else self.context.client
            yield commands.SendData(peer, event.data)
            now = monotonic()
            if now >= self.next_update:
                self.next_update = now + 1
                self.refresh()
        elif not isinstance(event, (TcpMessageInjected, UdpMessageInjected)):
            yield from super().relay_messages(event)
            if not self.flow.live:
                self.finish()

    def finish(self):
        self.flow.live = False
        self.summary["timestamp_end"] = self.context.client.timestamp_end or time()
        self.refresh()
        if self.view is not None:
            completed.append(self.flow.id)
            if len(completed) > COMPLETED_LIMIT:
                if flow := self.view.get_by_id(completed.popleft()):
                    self.view.remove([flow])


class MetadataTCP(MetadataRelay, TCPLayer):
    pass


class MetadataUDP(MetadataRelay, UDPLayer):
    pass


def with_passthrough_metadata(serialize):
    def flow_to_json(flow):
        result = serialize(flow)
        if summary := flow.metadata.get(METADATA_KEY):
            result["passthrough"] = dict(summary)
            result["messages_meta"] = {
                "contentLength": summary["bytes_from_client"] + summary["bytes_from_server"],
                "count": summary["chunks"],
                "timestamp_last": summary["timestamp_last"],
            }
            result["client_conn"]["timestamp_end"] = summary["timestamp_end"]
        return result

    return flow_to_json
