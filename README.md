# NERO Wisp — Cloudflare Worker

This is a Cloudflare Workers/Durable Objects port of the NERO Wisp relay. It is a separate deployment target; the existing Node/Render entrypoint is retained until the Cloudflare endpoint is deployed and browser-tested.

## Endpoints

- `GET /health`: service health.
- `GET /wisp/`: Wisp WebSocket endpoint (Wisp v1 and v2 handshake; TCP streams only).

## Deploy

1. Connect this repository to Cloudflare Workers or install Wrangler.
2. Deploy from the repository root using `npx wrangler deploy`.
3. Verify `/health` returns `status: ok`.
4. Verify a Wisp v2 client can connect and open a TCP stream to a public echo/test endpoint on port 443.
5. Only after the browser tests pass, change the NERO DEV Wisp setting to the new `wss://<worker-host>/wisp/` endpoint.

## Compatibility and safety

- Wisp v2 is advertised without extensions; UDP is intentionally disabled. NERO's Epoxy TLS adapter uses TCP streams.
- Only destination TCP ports 80 and 443 are allowed.
- Hostnames are resolved using Cloudflare DNS-over-HTTPS. All returned A records must be public IPv4 addresses; the selected address is pinned into the outbound TCP socket to reduce DNS-rebinding risk.
- Private, loopback, reserved, link-local, and carrier-grade NAT IPv4 ranges are rejected.
- Existing adult-domain denylist is preserved.
- Limits: 24 streams per WebSocket, four streams per hostname, 1 MiB incoming Wisp frame size, a 16 MiB WebSocket buffered-output ceiling, and per-IP limits of four active sessions / 30 new sessions per minute.
- WebSocket Origin is restricted by `ALLOWED_ORIGINS` (default: `https://beans.work.gd`). Add the exact NERO DEV origin to this variable before browser testing if DEV is served from a different origin.
- Cloudflare Workers/Durable Objects may disconnect sessions during runtime updates or infrastructure events. Clients must reconnect.
- This implementation has not yet been deployed or tested against NERO/Epoxy in a real browser. Keep the Render relay until verification is complete.
