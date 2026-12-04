# Bifrost Proxy

## Set up

1. In the app's **Configuration**, set `api_token` to a random token of at least 24 characters without spaces.
2. Start the app and open its web UI. Enter the token to sign in to Bifrost. For administrator access through the Home Assistant sidebar, turn on **Show in sidebar** on the app's Info page.
3. If the dashboard's live updates need an origin allowlist, put your browser's exact Home Assistant origin in `allowed_origins`. For example, use `http://homeassistant.local:8123` or your HTTPS Home Assistant address, without a trailing slash or path.
4. To enable proxy clients, set `proxy_password`, configure the HTTP or SOCKS5 port mapping under **Network**, and restart the app. Use `proxy_username` and `proxy_password` in the client.

| Option | Default | Purpose |
| --- | --- | --- |
| `api_token` | Required | Separate dashboard and management API token. |
| `proxy_username` | `bifrost` | Proxy account with letters, digits, dots, underscores, or hyphens. |
| `proxy_password` | Empty | Keep proxy access inside the app until a password of 12–72 UTF-8 bytes is set. |
| `allowed_origins` | Empty | Additional exact Home Assistant origins allowed for WebSockets. |
| `metrics_enabled` | `false` | Enable Prometheus collection. Configure its port mapping separately if a trusted scraper needs it. |

Container ports are 7080/tcp for HTTP and HTTPS CONNECT, 7180/tcp for SOCKS5, and 7090/tcp for optional metrics. All three host port mappings are off by default. Proxy authentication on a plain HTTP or SOCKS5 connection does not encrypt the credentials on the connection to the proxy. Use a trusted network.

## Configure routing

The default backend connects directly. To configure backends or routing, add `bifrost.yaml` to this app's configuration directory and restart. It accepts the upstream `backends`, `routes`, `access_control`, `rate_limit`, and `domain_blocklist` sections. Home Assistant options own the listeners and credentials. Treat the generated configuration shown in the dashboard as read-only. [Bifrost configuration reference](https://github.com/rennerdo30/bifrost-proxy/blob/a88fb5f47c4568a36fbbb53ac1eca92a6b8294a2/docs/src/content/docs/configuration.mdx)

## Migrate from a local app

The store app has a separate installation and configuration. Back up the local app, copy any routing sections you need into the new app configuration, and set new credentials. Verify the store app through Ingress with host ports disabled. Stop the local app before mapping its existing host ports on the store app.
