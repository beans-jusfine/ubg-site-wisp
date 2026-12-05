import http from "node:http";
import net from "node:net";
import { lookup } from "node:dns/promises";
import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";

// Prefer IPv4 first, keep DNS entries reasonably fresh, and cap
// multiplexed streams so one browser session cannot exhaust the service.
wisp.options.dns_ttl = 60;
wisp.options.dns_cache_size = 8192;
wisp.options.dns_result_order = "ipv4first";
wisp.options.stream_limit_total = 128;
wisp.options.stream_limit_per_host = 16;
logging.set_level(logging.WARN);

function probeTcp(host, port) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      resolve({ host, port, ok: false, error: "timeout" });
    }, 5000);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.destroy();
      resolve({ host, port, ok: true });
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      resolve({ host, port, ok: false, error: error.code || error.message });
    });
  });
}

const server = http.createServer(async (req, res) => {
  const pathname = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`).pathname;
  if (pathname === "/health") {
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ status: "ok", service: "nero-wisp", protocol: "wisp-v1-v2" }));
    return;
  }
  // Fixed-destination, read-only probe for the NERO Linux relay. This does
  // not accept arbitrary hosts and does not alter the production NERO proxy.
  if (pathname === "/diagnostics/wisp-tcp") {
    const result = await new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/wisp/`);
      ws.binaryType = "arraybuffer";
      let finished = false;
      let stage = "handshake";
      const timer = setTimeout(() => finish({ ok: false, stage, error: "timeout" }), 8000);
      const finish = (value) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        try { ws.close(); } catch {}
        resolve(value);
      };
      ws.onerror = () => finish({ ok: false, stage, error: "websocket error" });
      ws.onclose = () => { if (!finished) finish({ ok: false, stage, error: "websocket closed" }); };
      ws.onmessage = (event) => {
        const data = new Uint8Array(event.data);
        if (data.length < 5) return finish({ ok: false, stage, error: "short Wisp packet" });
        const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
        const type = data[0];
        const streamId = view.getUint32(1, true);
        if (stage === "handshake" && type === 0x03 && streamId === 0) {
          stage = "tcp-connect";
          const host = new TextEncoder().encode("1.1.1.1");
          const payload = new Uint8Array(3 + host.length);
          payload[0] = 1;
          new DataView(payload.buffer).setUint16(1, 80, true);
          payload.set(host, 3);
          const packet = new Uint8Array(5 + payload.length);
          packet[0] = 0x01;
          new DataView(packet.buffer).setUint32(1, 1, true);
          packet.set(payload, 5);
          ws.send(packet);
          const request = new TextEncoder().encode("GET / HTTP/1.1\\r\\nHost: one.one.one.one\\r\\nConnection: close\\r\\n\\r\\n");
          const dataPacket = new Uint8Array(5 + request.length);
          dataPacket[0] = 0x02;
          new DataView(dataPacket.buffer).setUint32(1, 1, true);
          dataPacket.set(request, 5);
          ws.send(dataPacket);
          return;
        }
        if (streamId !== 1) return;
        if (type === 0x02) {
          const body = new TextDecoder().decode(data.subarray(5));
          return finish({ ok: true, stage: "tcp-data", responsePreview: body.slice(0, 160) });
        }
        if (type === 0x04) {
          return finish({ ok: false, stage: "tcp-close", reason: data[5] ?? 1 });
        }
      };
    });
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ service: "nero-wisp", test: "local Wisp v1 -> outbound TCP", result }));
    return;
  }
  if (pathname === "/diagnostics/egress") {
    const dns = await lookup("fl.us.mirror.archlinuxarm.org", { all: true, verbatim: true })
      .then((records) => ({ ok: true, records }))
      .catch((error) => ({ ok: false, error: error.code || error.message }));
    const tcp = await Promise.all([
      probeTcp("1.1.1.1", 443),
      probeTcp("1.1.1.1", 80)
    ]);
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ service: "nero-wisp", dns, tcp }));
    return;
  }
  res.writeHead(pathname === "/" ? 200 : 404, {
    "Content-Type": "text/plain",
    "Cache-Control": "no-store"
  });
  res.end(pathname === "/" ? "NERO Wisp is running" : "Not found");
});

server.on("upgrade", (req, socket, head) => {
  let pathname = "/";
  try {
    pathname = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`).pathname;
  } catch {
    socket.destroy();
    return;
  }
  if (pathname !== "/wisp/") {
    socket.end();
    return;
  }

  // wisp-js checks the raw URL suffix. Strip query strings so /wisp/?x=1
  // still enters the Wisp protocol handler instead of the legacy WS proxy.
  req.url = "/wisp/";
  wisp.routeRequest(req, socket, head);
});

const port = Number(process.env.PORT || 8080);
server.listen(port, "0.0.0.0", () => {
  console.log(`NERO Wisp listening on 0.0.0.0:${port}`);
});
