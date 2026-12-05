# Cloudflare Mesh

This app enrolls Home Assistant OS as a Cloudflare Mesh node using
Cloudflare's container launcher and signed headless Linux package.
When enabled, the TCP relay exposes the
Home Assistant interface and WebSocket API on the node's Mesh IPv4
address, port 8123. Home Assistant's own authentication still applies.

## Setup

1. Create a dedicated node in **Cloudflare One → Networking → Mesh** and
   set its token in the app's **Connector token** field. You can also
   reference a Home Assistant secret using `!secret`.
2. Start the app with `relay_enabled` off. Find the assigned IPv4
   address in the app log and verify it against your node in Cloudflare.
3. Set a Gateway network policy allowing only the intended enrolled
   devices and users to reach that IPv4 address on TCP 8123. Verify the
   policy, set `relay_mesh_ipv4` to that exact address, turn on
   `relay_enabled`, and restart the app. After an address change, update
   the Gateway policy and then set the new address in the app.
4. From an authorized Mesh client, open `http://` followed by the
   node's Mesh IPv4 address and `:8123/`.

The app uses the internal Supervisor network and connects to Home
Assistant Core at `172.30.32.1:8123`. It requests the TUN device and
network capabilities within its container for the Mesh connector.
Connector registration data is kept in the app's persistent data directory.

To disable access, turn off `relay_enabled` and restart the app. Keep the
connector token and any app backups that contain it private.
