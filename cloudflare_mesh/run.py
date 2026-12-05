import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
from threading import Event
from time import monotonic

OPTIONS = Path("/data/options.json")
WARP_STATE = Path("/data/cloudflare-warp")
WARP_INTERFACE = "CloudflareWARP"
PORT = 8123
CORE_ADDRESS = "172.30.32.1"
CONNECT_TIMEOUT = 180
POLL_INTERVAL = 2


def read_options():
    try:
        options = json.loads(OPTIONS.read_text())
    except (OSError, ValueError):
        raise RuntimeError("Could not read Home Assistant app options.") from None
    if not isinstance(options, dict):
        raise RuntimeError("Home Assistant app options must be an object.")
    token = options.get("connector_token")
    if not isinstance(token, str) or not token or any(char.isspace() for char in token):
        raise RuntimeError("Set the Cloudflare Mesh connector token in app options.")
    enabled = options.get("relay_enabled", False)
    if not isinstance(enabled, bool):
        raise RuntimeError("The relay_enabled option must be a boolean.")
    if not enabled:
        return token, None

    expected = options.get("relay_mesh_ipv4")
    try:
        if not isinstance(expected, str):
            raise ValueError()
        address = ipaddress.IPv4Address(expected)
    except ValueError:
        raise RuntimeError("Set relay_mesh_ipv4 to the authorized Mesh IPv4 address.") from None
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise RuntimeError("Set relay_mesh_ipv4 to the authorized Mesh IPv4 address.")
    return token, str(address)


def command_json(*command):
    try:
        result = subprocess.run(
            command, check=True, capture_output=True, text=True, timeout=2
        )
        return json.loads(result.stdout)
    except (subprocess.SubprocessError, ValueError):
        return None


def connected_address():
    status = command_json("warp-cli", "--accept-tos", "--json", "status")
    if not status or status.get("status") != "Connected":
        return None

    interfaces = command_json(
        "ip", "-j", "-4", "address", "show", "dev", WARP_INTERFACE, "scope", "global"
    )
    if not interfaces or len(interfaces) != 1:
        return None
    addresses = interfaces[0].get("addr_info", [])
    if len(addresses) != 1:
        return None
    address = ipaddress.IPv4Address(addresses[0]["local"])
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    return str(address)


def start_relay(address):
    return subprocess.Popen(
        [
            "socat",
            "-t",
            "60",
            f"TCP4-LISTEN:{PORT},bind={address},so-bindtodevice={WARP_INTERFACE},reuseaddr,fork",
            f"TCP4:{CORE_ADDRESS}:{PORT}",
        ],
        start_new_session=True,
    )


def stop_process(process):
    if process is None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except ProcessLookupError:
        process.wait()
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def supervise(token, relay_mesh_ipv4, stop):
    WARP_STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    warp = subprocess.Popen(
        ["/entrypoint"],
        env=os.environ | {"MESH_NODE_TOKEN": token, "SRCNAT_ENABLED": "false"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    address = None
    relay = None
    deadline = monotonic() + CONNECT_TIMEOUT
    print("Waiting for a connected Cloudflare Mesh IPv4 address.", flush=True)
    try:
        while not stop.is_set():
            if warp.poll() is not None:
                raise RuntimeError(f"Cloudflare Mesh exited with status {warp.returncode}.")
            if relay is not None and relay.poll() is not None:
                raise RuntimeError(f"Home Assistant relay exited with status {relay.returncode}.")

            current_address = connected_address()
            if current_address != address:
                stop_process(relay)
                relay = None
                address = current_address
                if address is None:
                    deadline = monotonic() + CONNECT_TIMEOUT
                    print("Cloudflare Mesh disconnected. Waiting to reconnect.", flush=True)
                else:
                    print(f"Cloudflare Mesh connected. IPv4 address: {address}", flush=True)
                    if address == relay_mesh_ipv4:
                        relay = start_relay(address)
                        print(f"Starting the Home Assistant relay on {address}:{PORT}.", flush=True)
                    elif relay_mesh_ipv4 is not None:
                        print(
                            f"Relay disabled: connected IPv4 {address} does not match the authorized IPv4 {relay_mesh_ipv4}.",
                            flush=True,
                        )

            if address is None and monotonic() >= deadline:
                raise RuntimeError(
                    f"Cloudflare Mesh did not connect with one IPv4 address within {CONNECT_TIMEOUT} seconds."
                )
            stop.wait(POLL_INTERVAL)
    finally:
        stop_process(relay)
        stop_process(warp)


def main():
    os.environ.pop("SUPERVISOR_TOKEN", None)
    stop = Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    try:
        token, relay_mesh_ipv4 = read_options()
        version = subprocess.run(
            ("warp-cli", "--version"), check=True, capture_output=True, text=True, timeout=5
        )
        print(version.stdout.splitlines()[0], flush=True)
        supervise(token, relay_mesh_ipv4, stop)
    except RuntimeError as error:
        print(error, flush=True)
        return 1
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        print("Could not start or maintain the Cloudflare Mesh app.", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
