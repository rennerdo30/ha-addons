import json
import os
import pwd
import re
import secrets
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import bcrypt
import yaml


OPTIONS = Path("/data/options.json")
ROUTING = Path("/config/bifrost.yaml")
RUNTIME_CONFIG = Path("/run/ha-bifrost/server.yaml")
BINARY = "/app/bifrost-server"
ROUTING_KEYS = {"backends", "routes", "access_control", "rate_limit", "domain_blocklist"}


def load_options():
    try:
        options = json.loads(OPTIONS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError("Unable to read the Home Assistant app options.") from None
    if not isinstance(options, dict):
        raise ValueError("Home Assistant app options must be an object.")

    token = options.get("api_token")
    if not isinstance(token, str) or len(token) < 24 or any(char.isspace() for char in token):
        raise ValueError("Set api_token to a random token of at least 24 characters with no spaces.")
    username = options.get("proxy_username", "bifrost")
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
        raise ValueError("proxy_username must use 1–64 letters, digits, dots, underscores, or hyphens.")
    password = options.get("proxy_password", "")
    if not isinstance(password, str) or (
        password and (not password.strip() or not 12 <= len(password.encode()) <= 72)
    ):
        raise ValueError("proxy_password must be blank or use 12–72 UTF-8 bytes.")

    origins = options.get("allowed_origins", [])
    if not isinstance(origins, list):
        raise ValueError("allowed_origins must be a list of Home Assistant origins.")
    for index, origin in enumerate(origins, start=1):
        if not isinstance(origin, str) or not is_origin(origin):
            raise ValueError(f"allowed_origins entry {index} must be an exact HTTP or HTTPS origin.")
    metrics = options.get("metrics_enabled", False)
    if not isinstance(metrics, bool):
        raise ValueError("metrics_enabled must be a boolean.")
    return token, username, password, origins, metrics


def is_origin(value):
    try:
        origin = urlsplit(value)
        origin.port
    except ValueError:
        return False
    return (
        not any(char.isspace() for char in value)
        and "*" not in value
        and origin.scheme in {"http", "https"}
        and bool(origin.hostname)
        and origin.username is None
        and not origin.path
        and "?" not in value
        and "#" not in value
    )


def load_routing():
    try:
        source = ROUTING.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError:
        raise ValueError("Unable to read the optional bifrost.yaml.") from None
    try:
        routing = yaml.safe_load(source)
    except yaml.YAMLError:
        raise ValueError("The optional bifrost.yaml is invalid YAML.") from None
    if routing is None:
        return {}
    if not isinstance(routing, dict) or routing.keys() - ROUTING_KEYS:
        raise ValueError("bifrost.yaml supports backends, routes, access_control, rate_limit, and domain_blocklist.")
    return routing


def server_config(token, username, password, origins, metrics):
    password_bytes = (password or secrets.token_urlsafe(32)).encode()
    password_hash = bcrypt.hashpw(password_bytes, bcrypt.gensalt(rounds=12)).decode()
    return {
        "backends": [{"name": "direct", "type": "direct", "enabled": True}],
        "routes": [{"domains": ["*"], "backend": "direct", "priority": 1}],
        "rate_limit": {
            "enabled": True, "requests_per_second": 100, "burst_size": 200, "per_ip": True,
        },
        **load_routing(),
        # Bifrost requires at least one proxy listener. Keep it on loopback
        # until the owner supplies credentials for clients.
        "server": {
            "http": {"listen": ":7080" if password else "127.0.0.1:7080"},
            "socks5": {"listen": ":7180" if password else ""},
        },
        "auth": {"providers": [{
            "name": "home-assistant", "type": "native", "enabled": True, "priority": 1,
            "config": {"users": [{"username": username, "password_hash": password_hash}]},
        }]},
        "api": {"enabled": True, "listen": ":7082", "token": token, "allowed_origins": origins},
        "metrics": {"enabled": metrics, "listen": ":7090", "path": "/metrics"},
        "mesh": {"enabled": False},
        "auto_update": {"enabled": False},
    }


def main():
    os.umask(0o077)
    try:
        config = server_config(*load_options())
        account = pwd.getpwnam("bifrost")
        RUNTIME_CONFIG.parent.mkdir(mode=0o750, exist_ok=True)
        RUNTIME_CONFIG.write_text(yaml.safe_dump(config), encoding="utf-8")
        os.chown(RUNTIME_CONFIG.parent, 0, account.pw_gid)
        RUNTIME_CONFIG.parent.chmod(0o750)
        os.chown(RUNTIME_CONFIG, 0, account.pw_gid)
        RUNTIME_CONFIG.chmod(0o640)
        os.initgroups(account.pw_name, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        if subprocess.run(
            [BINARY, "validate", "--config", str(RUNTIME_CONFIG)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode:
            raise ValueError("Bifrost rejected the configuration. Check the add-on options and any custom bifrost.yaml.")
        os.execv(BINARY, [BINARY, "--config", str(RUNTIME_CONFIG)])
    except ValueError as error:
        print(error, file=sys.stderr)
    except OSError:
        print("Unable to prepare or start Bifrost.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
