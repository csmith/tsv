# Changelog

## 1.2.6 - 2026-12-12

- Update golang.org/x/net to 0.64.0 (GO-2026-7051)

## 1.2.5 - 2026-12-10

- Fix proxied connections being closed after 5 minutes even when active;
  they now only close after 5 minutes idle
- Fix health checks leaving connections open through the tunnel
- `TAILSCALE_CONFIG_DIR` can now be overridden in the Docker image
- Dependency updates

## 1.2.4 - 2026-12-04

- Bump Tailscale version to enable PQC handshakes
- Dependency updates

## 1.2.3 - 2026-11-12

- Update to Go 1.27.4

## 1.2.2 - 2026-11-07

- Dependency updates

## 1.2.1 - 2026-10-24

- Built with Go 1.27.3, fixing vulnerabilities in the standard library including:
  - HTTP/2 server memory exhaustion, CPU exhaustion and crashes (CVE-2026-78659, CVE-2026-78669, CVE-2026-97032)
  - HTTP/1 connection desynchronisation after `CONNECT` requests (CVE-2026-56866, CVE-2026-94439)
  - Compromised intermediate certificates not being distrusted (CVE-2026-111943)
- Dependency updates, including Tailscale 1.102.4

## 1.2.0 - 2026-08-17

- WireGuard endpoint hostnames are now re-resolved on every health-check-triggered restart, rotating through the resolved addresses so a single dead pool member is routed around instead of being retried indefinitely.
- Added `WG_ENDPOINT_PROTOCOLS` setting to control which IP protocols (and in what preference order) are used for the endpoint (defaults to `4,6`).

## 1.1.0 - 2026-04-04

- Dependency updates

## 1.0.0 - 2025-09-30

_Initial release._
