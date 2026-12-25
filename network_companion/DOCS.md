# Configuration

Choose explicit endpoints that you own or have permission to monitor. Start with a LAN gateway or bridge management endpoint, a known internet endpoint, a tailnet peer, and a local application. Use an endpoint that actually responds to your selected probe; not every router provides an HTTP or TCP service.

The following is illustrative only; replace the reserved example addresses and hostnames with your own. There are no default outbound checks.

```yaml
interval: 60
timeout: 5
targets:
  - name: Local gateway management
    layer: local
    kind: tcp
    host: 192.0.2.1
    port: 443
  - name: Internet name resolution
    layer: internet
    kind: dns
    host: example.com
  - name: Remote VPN host
    layer: tailnet
    kind: tcp
    host: peer.example.invalid
    port: 22
  - name: Web service
    layer: service
    kind: https
    host: app.example.invalid
    path: /health
    expected_status: 200
```

- `interval`: target interval between cycles (15–3600 seconds). A cycle never overlaps the previous cycle.
- `timeout`: per-check network deadline (1–20 seconds, plus small process-start overhead).
- `targets`: up to 24 checks, with unique names.
- `layer`: local, internet, tailnet or service. These are labels, not routes. Grouping by layer lets the UI indicate which dependencies may have failed first.
- `kind`: dns (system resolver), tcp (one port), http or https (GET headers only; no response body retained). HTTPS validates the certificate and hostname; no redirects are followed.
- `host`: hostname or IP address, not a URL.
- `port`: required for TCP; defaults to 80 or 443 for HTTP/HTTPS.
- `path`: optional HTTP path, default /. No query, fragment, credentials or arbitrary request headers.
- `expected_status`: optional exact HTTP status; otherwise 200–399 passes. For a deliberately protected service, a known 401/403 can be used to test reachability without credentials.

Save configuration, restart the add-on, then click **Open Web UI**. The dashboard shows results by layer, the stage that failed (DNS, connect, TLS or HTTP), latency, and up to 100 recent state/phase transitions. History is kept in RAM and resets at restart.

## Scope and limitations

Network Companion probes from its own container's network namespace rather than the host's interface. Reachability of a Tailscale/Headscale peer depends on the installed routing and DNS; the app does not join the tailnet, read VPN keys, change routes, or claim to report Wi-Fi signal strength. For more meaningful diagnosis configure both direct-IP and hostname checks, and select separate local, upstream and remote targets. A failed TCP port does not prove a device is offline. A successful DNS lookup does not prove an internet path works. The UI gives hypotheses rather than an automatic root-cause verdict.

Access is through authenticated Home Assistant ingress only, restricted to administrators. No external port is published. Only the ingress proxy can read the dashboard and its read-only JSON endpoint (`api/status`, relative to the ingress URL); loopback health is restricted to the container. No target credentials are accepted. No discovered endpoints or subnet/port scans. No Home Assistant API access or automatic entity creation in this release. Future versions may add native entities, outage history and Wi-Fi/VPN telemetry through explicit supported integrations.
