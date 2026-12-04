# Changelog

## 12.3.1.2

- Learn TLS passthrough destinations after client handshake failures.
- Persist learned hosts across restarts and add a reset option. Manual ignore rules remain available.

## 12.3.1.1

- Add the optional Home Assistant sidebar shortcut through Ingress.
- Allow Home Assistant to embed mitmweb on the same origin while retaining mitmweb authentication.

## 12.3.1

- Initial Home Assistant app using mitmproxy 12.3.1.
- Run the regular and WireGuard proxies alongside authenticated mitmweb.
- Persist CA and WireGuard keys, and suppress the client profile in startup logs.
