import http from "node:http";
import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";

// Prefer IPv4 first on Railway, keep DNS entries reasonably fresh, and cap
// multiplexed streams so one browser session cannot exhaust the service.
wisp.options.dns_ttl = 60;
wisp.options.dns_cache_size = 8192;
wisp.options.dns_result_order = "ipv4first";
wisp.options.stream_limit_total = 128;
wisp.options.stream_limit_per_host = 16;
logging.set_level(logging.WARN);

const server = http.createServer((req, res) => {
  const pathname = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`).pathname;
  if (pathname === "/health") {
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ status: "ok", service: "nero-wisp", protocol: "wisp-v1-v2" }));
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
