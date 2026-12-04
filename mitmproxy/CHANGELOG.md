# Changelog

## 12.3.1.7

- Learn TCP passthrough when a client closes within two seconds of a TLS handshake without sending any decrypted application bytes.
- Count early closes in the app log and keep inspecting hosts that already carried decrypted client data during this run.

## 12.3.1.6

- Repair the QUIC handoff after a learned TLS failure so a retry reaches the origin and appears as a metadata-only UDP flow.

## 12.3.1.5

- Include the transport and destination in WireGuard connection logs, including connections that close before mitmweb records a flow.
- Log parsed QUIC ClientHellos and completed WireGuard client handshakes with their destination and SNI.

## 12.3.1.4

- Learn passthrough destinations after upstream TLS handshake failures. Later connections pass through with the origin's certificate, and upstream verification remains enabled for interception.
- Log and count client TLS, upstream TLS, and upstream connection failures with the client, destination, and failure reason.

## 12.3.1.3

- Display learned and manually ignored TCP and UDP connections with metadata in mitmweb.
- Count bytes in each direction and per-host hits. Keep the latest 500 completed passthrough flows without storing encrypted payloads.
- Log the client and SNI for TLS learning and identify the destination in upstream TLS failure logs.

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
