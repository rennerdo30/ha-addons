import json
import logging
import os
import pwd
import re
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from argon2 import PasswordHasher
from mitmproxy.tools.main import mitmweb


OPTIONS_FILE = Path("/data/options.json")
STATE_DIR = Path("/data/mitmproxy")
LOG_LEVELS = {"debug": "debug", "info": "info", "warning": "warn", "error": "error"}


def read_options():
    try:
        options = json.loads(OPTIONS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError("Unable to read the Home Assistant app options.") from None
    if not isinstance(options, dict):
        raise ValueError("Home Assistant app options must be an object.")

    password = options.get("web_password")
    if not isinstance(password, str) or not password.strip():
        raise ValueError("Set web_password in the app configuration before starting.")

    anticache = options.get("anticache", False)
    if not isinstance(anticache, bool):
        raise ValueError("anticache must be a boolean.")

    ignore_hosts = options.get("ignore_hosts", [])
    if not isinstance(ignore_hosts, list):
        raise ValueError("ignore_hosts must be a list.")
    for index, pattern in enumerate(ignore_hosts, start=1):
        try:
            if not isinstance(pattern, str) or not pattern:
                raise ValueError
            re.compile(pattern)
        except (ValueError, re.error):
            raise ValueError(f"ignore_hosts entry {index} must be a valid, nonempty regex.") from None

    level = options.get("log_level", "info")
    if not isinstance(level, str) or level not in LOG_LEVELS:
        raise ValueError("log_level must be debug, info, warning, or error.")
    return password, anticache, ignore_hosts, LOG_LEVELS[level]


def prepare_state_directory():
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    if os.geteuid() == 0:
        account = pwd.getpwnam("mitmproxy")
        os.chown(STATE_DIR, account.pw_uid, account.pw_gid)
        os.initgroups(account.pw_name, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        os.environ["HOME"] = account.pw_dir
    STATE_DIR.chmod(0o700)


def write_web_auth(password):
    with TemporaryDirectory(dir=STATE_DIR) as temporary:
        config = Path(temporary) / "config.yaml"
        config.write_text(
            json.dumps({"web_password": PasswordHasher().hash(password)}) + "\n",
            encoding="utf-8",
        )
        config.replace(STATE_DIR / "config.yaml")


def hide_wireguard_configuration(record):
    # mitmproxy 12.3 logs a full WireGuard client profile at startup.
    return not re.search(r"(?im)^\s*(?:\[Interface\]|PrivateKey\s*=)", record.getMessage())


def main():
    os.umask(0o077)
    try:
        password, anticache, ignore_hosts, level = read_options()
        prepare_state_directory()
        write_web_auth(password)
    except ValueError as error:
        print(f"[{datetime.now():%H:%M:%S}] {error}", flush=True)
        return 1
    except OSError:
        print(f"[{datetime.now():%H:%M:%S}] Unable to prepare private mitmproxy data.", flush=True)
        return 1

    logging.getLogger("mitmproxy.proxy.mode_servers").addFilter(hide_wireguard_configuration)
    args = [
        "--mode", "regular@8080",
        "--mode", f"wireguard:{STATE_DIR / 'wireguard.conf'}@51820",
        "--web-host", "0.0.0.0",
        "--web-port", "8081",
        "--set", f"confdir={STATE_DIR}",
        "--set", "web_open_browser=false",
        "--set", f"termlog_verbosity={level}",
        "--anticache" if anticache else "--no-anticache",
    ]
    args.extend(f"--ignore-hosts={pattern}" for pattern in ignore_hosts)
    return mitmweb(args)


if __name__ == "__main__":
    sys.exit(main())
