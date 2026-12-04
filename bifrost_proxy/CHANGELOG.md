# Changelog

## 0.1.0-beta.2

- Check dashboard readiness at five-second intervals so Home Assistant can complete app startup within its request timeout.

## 0.1.0-beta.1

- Publish the first beta for amd64 and aarch64, pinned to Bifrost server commit `a88fb5f`.
- Add administrator-only Home Assistant Ingress and optional sidebar access.
- Require a management token. Require a separate proxy password before exposing proxy listeners.
- Keep host port mappings and Prometheus metrics disabled by default.
