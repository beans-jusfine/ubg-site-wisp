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
