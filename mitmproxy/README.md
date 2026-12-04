# mitmproxy for Home Assistant

Run one mitmweb process with a regular HTTP proxy on TCP 8080, a WireGuard server on UDP 51820, and an authenticated web interface on TCP 8081. Home Assistant builds the app locally for amd64 or aarch64.

## Set up

1. Install the app. In **Configuration**, set a strong, unique `web_password` and save.
2. Start the app and select **Open web UI**. Turn on **Show in sidebar** on the app page if you want a **mitmproxy** shortcut in Home Assistant. The shortcut is available to Home Assistant administrators. mitmweb still asks for the configured web password.
3. To test the regular proxy, point a test client's HTTP proxy at the Home Assistant host on TCP 8080.
4. To test WireGuard, get the client profile from mitmweb's WireGuard section. If the endpoint shows a container address, use the Home Assistant host address and the published UDP port. Treat the profile as a credential.

The regular proxy port has no authentication. Keep it on a trusted network with the web and WireGuard ports, and keep all three off the public internet. Use traffic capture on devices you own or have permission to inspect. Install the generated CA only on test devices that need HTTPS inspection. The CA and WireGuard keys are kept in the app's private data directory and survive restarts and updates. The WireGuard profile is filtered out of startup logs.

## Options

| Option | Default | Behavior |
| --- | --- | --- |
| `web_password` | Required | Password for mitmweb. The app supplies an Argon2 hash to mitmproxy. |
| `anticache` | `false` | When enabled, removes conditional request headers to ask origins for a full response. |
| `ignore_hosts` | `[]` | Regular expressions for hosts or addresses to pass through without inspection. |
| `log_level` | `info` | Use `debug`, `info`, `warning`, or `error` for the app log. |

Restart the app after changing options. Review Dependabot image updates, then update the app version and changelog along with the Docker pin so Home Assistant offers the release.
