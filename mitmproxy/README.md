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
| `tls_passthrough` | `auto` | Learn a TLS destination after a failed handshake or a quick client disconnect after a TCP handshake. Use `off` to disable learning and ignore the saved list. |
| `tls_passthrough_reset` | `0` | Increase this number and restart in `auto` mode to clear the learned list. |
| `log_level` | `info` | Use `debug`, `info`, `warning`, or `error` for the app log. |

Restart the app after changing options. Review Dependabot image updates, then update the app version and changelog along with the Docker pin so Home Assistant offers the release.

### Automatic TLS passthrough

In `auto` mode, a failed client or upstream TLS handshake teaches the app to pass subsequent connections to that hostname through unchanged. When the client supplies no TLS server name, the app uses the destination address. The connection that encountered the failure may need to be retried. Upstream certificate verification stays enabled for intercepted connections. During passthrough, the client receives the original server certificate and applies its own trust policy. Learned destinations apply to every client using this app. Other destinations remain eligible for interception. `ignore_hosts` rules still pass matching destinations through immediately.

This also applies to QUIC over WireGuard. After learning a failed QUIC handshake, the app forwards the next connection as UDP and displays its SNI and transfer metadata in mitmweb. Unlearned QUIC connections remain eligible for HTTP/3 inspection.

For TCP, `auto` also learns when the client closes within two seconds of a completed TLS handshake without sending any decrypted application data. Some apps check the origin certificate after the handshake. This pattern can also occur when a client abandons an unused connection. The app keeps inspecting destinations where it already received decrypted client data during the current run. It resumes inspection if a concurrent intercepted connection later sends decrypted data. Early closes are counted per destination and logged with the client address, SNI and elapsed time.

The app log reports client TLS, upstream TLS, and upstream connection failures with the client, destination, reason, and count for that failure type since startup. WireGuard connection entries also show TCP or UDP and the destination, even if the connection closes before a flow appears in mitmweb. These diagnostics are also available with learning turned off. An upstream connection failure alone leaves the learned list unchanged.

The learned list is stored in the app's private data at `/data/mitmproxy/tls_passthrough.json` and survives updates and restarts. Learning follows [mitmproxy's conservative passthrough example](https://github.com/mitmproxy/mitmproxy/blob/v12.3.1/examples/contrib/tls_passthrough.py).

Learned and manually ignored connections appear as TCP or UDP flows in mitmweb. Open a flow for its client, destination, SNI when available, and connection times. The flow comment shows bytes sent and received and the destination's hit count for this run. The flow records metadata only. The app keeps the latest 500 completed passthrough flows and up to 2,048 destination counters. Counters restart at zero when the app restarts. The learned host list is unaffected by those limits.
