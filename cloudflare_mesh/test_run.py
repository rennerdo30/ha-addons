import base64
from contextlib import redirect_stdout
from hashlib import sha1
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import shutil
import socket
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
import unittest
from unittest.mock import Mock, patch

import run

AUTH_FRAME = b'{"type":"auth_required"}'


class OptionTests(unittest.TestCase):
    def test_relay_defaults_off_and_requires_a_boolean_and_authorized_ipv4(self):
        with TemporaryDirectory() as directory:
            options_path = Path(directory) / "options.json"
            with patch.object(run, "OPTIONS", options_path):
                options_path.write_text('{"connector_token":"test-token"}')
                self.assertEqual(run.read_options(), ("test-token", None))

                for invalid in ("false", 1):
                    options_path.write_text(
                        json.dumps({"connector_token": "test-token", "relay_enabled": invalid})
                    )
                    with self.assertRaisesRegex(RuntimeError, "must be a boolean"):
                        run.read_options()

                for invalid in ("", "::1", "0.0.0.0", "127.0.0.1", "224.0.0.1", 1):
                    options_path.write_text(
                        json.dumps(
                            {
                                "connector_token": "test-token",
                                "relay_enabled": True,
                                "relay_mesh_ipv4": invalid,
                            }
                        )
                    )
                    with self.assertRaisesRegex(RuntimeError, "authorized Mesh IPv4"):
                        run.read_options()

                options_path.write_text(
                    '{"connector_token":"test-token","relay_enabled":true,"relay_mesh_ipv4":"100.96.0.8"}'
                )
                self.assertEqual(run.read_options(), ("test-token", "100.96.0.8"))

    def test_discovery_and_changed_address_cannot_open_a_listener(self):
        for expected in (None, "100.96.0.9"):
            with self.subTest(expected=expected):
                stop = Mock()
                stop.is_set.side_effect = [False, True]
                output = io.StringIO()
                with (
                    TemporaryDirectory() as directory,
                    patch.object(run, "WARP_STATE", Path(directory) / "warp"),
                    patch.object(run, "connected_address", return_value="100.96.0.8"),
                    patch.object(run, "start_relay") as relay,
                    patch.object(run, "stop_process"),
                    patch.object(run.subprocess, "Popen") as spawn,
                    redirect_stdout(output),
                ):
                    spawn.return_value.poll.return_value = None
                    run.supervise("test-token", expected, stop)
                relay.assert_not_called()
                self.assertIn("IPv4 address: 100.96.0.8", output.getvalue())
                self.assertNotIn("test-token", output.getvalue())
                if expected is not None:
                    self.assertIn("authorized IPv4 100.96.0.9", output.getvalue())

    def test_address_reassignment_closes_the_existing_listener(self):
        stop = Mock()
        stop.is_set.side_effect = [False, False, True]
        with (
            TemporaryDirectory() as directory,
            patch.object(run, "WARP_STATE", Path(directory) / "warp"),
            patch.object(run, "connected_address", side_effect=["100.96.0.8", "100.96.0.9"]),
            patch.object(run, "start_relay") as relay,
            patch.object(run, "stop_process") as terminate,
            patch.object(run.subprocess, "Popen") as spawn,
            redirect_stdout(io.StringIO()),
        ):
            spawn.return_value.poll.return_value = None
            relay.return_value.poll.return_value = None
            run.supervise("test-token", "100.96.0.8", stop)
        relay.assert_called_once_with("100.96.0.8")
        terminate.assert_any_call(relay.return_value)


class HomeAssistantBackend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/api/websocket":
            key = self.headers["Sec-WebSocket-Key"]
            digest = sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(digest).decode())
            self.end_headers()
            self.wfile.write(bytes((0x81, len(AUTH_FRAME))) + AUTH_FRAME)
            self.close_connection = True
            return

        if self.path == "/slow":
            sleep(1)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


@unittest.skipUnless(shutil.which("socat"), "requires the app image's socat")
class RelayTests(unittest.TestCase):
    def test_keep_alive_websocket_and_reply_after_client_half_close(self):
        with ThreadingHTTPServer(("127.0.0.2", run.PORT), HomeAssistantBackend) as backend:
            backend.daemon_threads = True
            worker = Thread(target=backend.serve_forever, daemon=True)
            worker.start()
            with patch.multiple(run, WARP_INTERFACE="lo", CORE_ADDRESS="127.0.0.2"):
                relay = run.start_relay("127.0.0.1")
            try:
                self.wait_for_relay()
                client = http.client.HTTPConnection("127.0.0.1", run.PORT, timeout=3)
                try:
                    for request_path in ("/", "/second"):
                        client.request("GET", request_path)
                        response = client.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.read(), b"ok")
                        self.assertFalse(response.will_close)
                finally:
                    client.close()

                with socket.create_connection(("127.0.0.1", run.PORT), timeout=3) as connection:
                    connection.sendall(
                        b"GET /slow HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
                    )
                    connection.shutdown(socket.SHUT_WR)
                    response = http.client.HTTPResponse(connection)
                    response.begin()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), b"ok")

                with socket.create_connection(("127.0.0.1", run.PORT), timeout=3) as connection:
                    connection.sendall(
                        b"GET /api/websocket HTTP/1.1\r\nHost: test\r\n"
                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        b"Sec-WebSocket-Version: 13\r\n\r\n"
                    )
                    with connection.makefile("rb") as stream:
                        self.assertIn(b"101", stream.readline())
                        while stream.readline() not in (b"\r\n", b""):
                            pass
                        self.assertEqual(stream.read(2), bytes((0x81, len(AUTH_FRAME))))
                        self.assertEqual(stream.read(len(AUTH_FRAME)), AUTH_FRAME)
            finally:
                run.stop_process(relay)
                backend.shutdown()
                worker.join(timeout=3)

    def wait_for_relay(self):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", run.PORT), timeout=0.2):
                    return
            except OSError:
                sleep(0.05)
        self.fail("Relay did not bind to loopback.")
