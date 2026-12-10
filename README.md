# Tailscale VPN gateway

A small application that connects to Tailscale, advertises itself as an
app connector and exit node, and punts all incoming traffic over a wireguard
VPN connection.

All the networking code runs in userspace, so the whole thing can run in an
unprivileged docker container.

Use this if you want to:

- Have an exit node that transits over a commercial VPN other than Mullvad
- Have an exit node that uses Mullvad without Tailscale knowing about it
- Route some websites over a VPN to avoid geo-blocking, age-gating, and other pains

## Running

The recommended way to run tsv is via Docker. Here's a sample compose file:

```yaml
services:
  tsv:
    image: ghcr.io/csmith/tsv:latest
    restart: always
    environment:
      # Minimum required settings:
      WG_PRIVATE_KEY:   # private key 
      WG_PUBLIC_KEY:    # public key
      WG_ADDRESS:       # client addresses (comma-separated)
      WG_ENDPOINT:      # remote endpoint (can be ip:port or host:port)
      
      # Optional wireguard settings:
      WG_PRESHARED_KEY:      # pre-shared key
      WG_DNS:                # DNS servers used inside the tunnel (comma-separated, defaults to 9.9.9.9);
                             # currently only used by the health check, see "DNS" below
      WG_MTU:                # MTU (defaults to 1420)
      WG_ALLOWED_IPS:        # Allowed IP ranges (comma-separated defaults to 0.0.0.0/0,::/0)
      WG_ENDPOINT_PROTOCOLS: # IP protocols to use for the endpoint, in preference
                             # order (comma-separated, defaults to 4,6)
      
      # Optional healthcheck settings:
      WG_HEALTH_CHECK_URL:    # URL to request to check connectivity, should return a 204 (default https://www.gstatic.com/generate_204)
      WG_HEALTH_CHECK_PERIOD: # How often to check connectivity (default 30s) 

      # Optional tailscale settings:
      TAILSCALE_HOSTNAME:   # Hostname to advertise on the tailnet (default tsv)
      TAILSCALE_CONFIG_DIR: # Directory to persist tailscale state (default /config)

      # Optional logging settings
      LOG_LEVEL:  # logging level: debug, info, warn, or error (default info)
      LOG_FORMAT: # logging format: text or json (default text)
    volumes:
      - tailscale:/config

volumes:
  tailscale:  
```

When you first run `tsv`, look at the logs for the link to authorise the node
with Tailscale.

Configure the node as either an exit node or as an app connector (or both) in
the Tailscale admin console

## DNS

DNS lookups from tailnet clients don't go through the VPN. When a client uses
tsv as an exit node or app connector, Tailscale sends its lookups to tsv, which
resolves them from the host's own network using the host's resolver. Only the
connections themselves go through the VPN. That means whoever runs the host's
resolver sees the names being looked up, and the answers are chosen for the
host's location rather than the VPN's.

As an app connector, this only exposes lookups for the routed domains. As an
exit node, it exposes all of the client's lookups. To avoid that, add a public
global nameserver in the Tailscale admin console and enable its "Use with exit
node" setting: clients then keep querying that nameserver while using the exit
node, and as it's a public address the queries are routed through tsv and the
VPN.

`WG_DNS` doesn't change any of this: it sets the resolver used inside the
tunnel, which currently only the health check uses.

## Provenance

This project was primarily created with Claude Code, but with a strong guiding
hand. It's not "vibe coded", but an LLM was still the primary author of most
lines of code. I believe it meets the same sort of standards I'd aim for with
hand-crafted code, but some slop may slip through. I understand if you
prefer not to use LLM-created software, and welcome human-authored alternatives
(I just don't personally have the time/motivation to do so).
