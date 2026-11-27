import { connect } from "cloudflare:sockets";

const MAX_STREAMS = 24;
const MAX_STREAMS_PER_HOST = 4;
const MAX_FRAME_BYTES = 1024 * 1024;
const SEND_WINDOW = 128;
const CONTINUE_EVERY = 64;
const ALLOWED_PORTS = new Set([80, 443]);
const BLOCKED_HOSTS = new Set([
  "localhost", "localhost.localdomain",
  "pornhub.com", "www.pornhub.com", "xvideos.com", "www.xvideos.com",
  "xhamster.com", "www.xhamster.com", "xnxx.com", "www.xnxx.com",
  "youporn.com", "www.youporn.com", "redtube.com", "www.redtube.com",
  "spankbang.com", "www.spankbang.com", "tube8.com", "www.tube8.com",
  "youjizz.com", "www.youjizz.com"
]);
const BLOCKED_SUFFIXES = [
  ".pornhub.com", ".xvideos.com", ".xhamster.com", ".xnxx.com",
  ".youporn.com", ".redtube.com", ".spankbang.com", ".tube8.com", ".youjizz.com"
];

function packet(type, streamId, payload = new Uint8Array()) {
  const output = new Uint8Array(5 + payload.length);
  const view = new DataView(output.buffer);
  view.setUint8(0, type);
  view.setUint32(1, streamId, true);
  output.set(payload, 5);
  return output;
}
function continuePacket(streamId = 0, remaining = SEND_WINDOW) {
  const payload = new Uint8Array(4);
  new DataView(payload.buffer).setUint32(0, remaining, true);
  return packet(3, streamId, payload);
}
function closePacket(streamId, reason = 3) {
  return packet(4, streamId, Uint8Array.of(reason));
}
function dataPacket(streamId, bytes) {
  return packet(2, streamId, bytes);
}
function parsePacket(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.byteLength < 5 || bytes.byteLength > MAX_FRAME_BYTES) throw new Error("Invalid Wisp frame size");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = view.getUint8(0);
  const streamId = view.getUint32(1, true);
  const payload = bytes.subarray(5);
  if (type === 1) {
    if (payload.length < 3) throw new Error("Invalid CONNECT packet");
    return {
      type, streamId,
      streamType: payload[0],
      port: new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint16(1, true),
      hostname: new TextDecoder().decode(payload.subarray(3)).trim()
    };
  }
  if (type === 2) return { type, streamId, payload };
  if (type === 3) return { type, streamId };
  if (type === 4) return { type, streamId, reason: payload[0] ?? 1 };
  if (type === 5) return { type, streamId, payload };
  throw new Error("Unknown Wisp packet type");
}
function isPublicIPv4(value) {
  const p = value.split(".").map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a,b,c] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 168 || (b === 0 && c === 0) || (b === 0 && c === 2) || (b === 88 && c === 99))) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}
async function resolvePublicIPv4(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253 || host === "localhost" || host.endsWith(".localhost") ||
      host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".test") ||
      BLOCKED_HOSTS.has(host) || BLOCKED_SUFFIXES.some(suffix => host.endsWith(suffix)) ||
      /^[0-9.]+$/.test(host) || !/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host)) {
    throw new Error("Destination hostname is not allowed");
  }
  const endpoint = new URL("https://cloudflare-dns.com/dns-query");
  endpoint.searchParams.set("name", host);
  endpoint.searchParams.set("type", "A");
  const response = await fetch(endpoint, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error("DNS lookup failed");
  const result = await response.json();
  if (result.Status !== 0 || !Array.isArray(result.Answer)) throw new Error("DNS lookup failed");
  const addresses = result.Answer.filter(item => item.type === 1).map(item => item.data);
  if (!addresses.length || addresses.some(address => !isPublicIPv4(address))) {
    throw new Error("Destination resolves to a blocked address");
  }
  return addresses[0];
}

export class WispConnection {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket upgrade required", { status: 426 });
    }
    const url = new URL(request.url);
    if (url.pathname !== "/wisp/") return new Response("Not found", { status: 404 });

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    const wantsV2 = (request.headers.get("Sec-WebSocket-Protocol") || "")
      .split(",").map(value => value.trim()).includes("wisp-v2");
    const gateId = request.headers.get("x-nero-gate-id");
    let gateReleased = false;
    const releaseGate = async () => {
      if (gateReleased || !gateId) return;
      gateReleased = true;
      try {
        const gate = this.env.WISP_GATE.get(this.env.WISP_GATE.idFromName(gateId));
        await gate.fetch("https://gate/release", { method: "POST" });
      } catch {}
    };
    const streams = new Map();
    const hostCounts = new Map();
    let closed = false;
    let handshakeComplete = !wantsV2;
    let incomingDataPackets = 0;
    let messageChain = Promise.resolve();

    const send = bytes => {
      if (closed || server.readyState !== WebSocket.OPEN) return false;
      if (server.bufferedAmount > 16 * 1024 * 1024) {
        shutdown(1013, "Backpressure limit reached");
        return false;
      }
      server.send(bytes);
      return true;
    };
    const closeStream = async (id, reason = 3, notify = true) => {
      const stream = streams.get(id);
      if (!stream) return;
      streams.delete(id);
      hostCounts.set(stream.hostname, Math.max(0, (hostCounts.get(stream.hostname) || 1) - 1));
      try { await stream.writer?.close(); } catch {}
      try { await stream.socket?.close(); } catch {}
      try { stream.reader?.cancel(); } catch {}
      if (notify) send(closePacket(id, reason));
    };
    const shutdown = (code = 1000, reason = "closed") => {
      if (closed) return;
      closed = true;
      for (const id of [...streams.keys()]) void closeStream(id, 2, false);
      try { server.close(code, reason.slice(0, 100)); } catch {}
      void releaseGate();
    };

    const openStream = async packetData => {
      const { streamId, streamType, hostname, port } = packetData;
      if (!handshakeComplete || streamType !== 1 || !ALLOWED_PORTS.has(port) ||
          !hostname || streams.size >= MAX_STREAMS ||
          (hostCounts.get(hostname) || 0) >= MAX_STREAMS_PER_HOST) {
        send(closePacket(streamId, 0x48));
        return;
      }
      const stream = { hostname, socket: null, reader: null, writer: null, pending: [], pendingBytes: 0, closed: false };
      streams.set(streamId, stream);
      hostCounts.set(hostname, (hostCounts.get(hostname) || 0) + 1);
      try {
        const ip = await resolvePublicIPv4(hostname);
        if (closed || !streams.has(streamId)) return;
        const socket = connect({ hostname: ip, port }, { secureTransport: "off", allowHalfOpen: false });
        stream.socket = socket;
        await socket.opened;
        if (closed || !streams.has(streamId)) {
          await socket.close();
          return;
        }
        stream.reader = socket.readable.getReader();
        stream.writer = socket.writable.getWriter();
        for (const chunk of stream.pending) await stream.writer.write(chunk);
        stream.pending = [];
        stream.pendingBytes = 0;
        send(continuePacket(streamId, SEND_WINDOW));
        (async () => {
          try {
            while (!closed && streams.has(streamId)) {
              const { value, done } = await stream.reader.read();
              if (done) break;
              if (value?.byteLength) send(dataPacket(streamId, value));
            }
          } catch {}
          if (streams.has(streamId)) await closeStream(streamId, 2);
        })();
      } catch {
        await closeStream(streamId, 0x44);
      }
    };

    const handleMessage = async raw => {
      let bytes;
      if (raw instanceof ArrayBuffer) bytes = new Uint8Array(raw);
      else if (ArrayBuffer.isView(raw)) bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
      else if (raw instanceof Blob) bytes = new Uint8Array(await raw.arrayBuffer());
      else return;
      const parsed = parsePacket(bytes);
      if (parsed.streamId === 0 && wantsV2 && !handshakeComplete) {
        if (parsed.type !== 5 || parsed.payload.length < 2 || parsed.payload[0] !== 2) {
          shutdown(1002, "Invalid Wisp v2 handshake");
          return;
        }
        handshakeComplete = true;
        send(continuePacket(0, SEND_WINDOW));
        return;
      }
      if (parsed.type === 1) {
        await openStream(parsed);
      } else if (parsed.type === 2) {
        const stream = streams.get(parsed.streamId);
        if (!stream) return;
        if (!stream.writer) {
          if (stream.pendingBytes + parsed.payload.byteLength > 4 * 1024 * 1024) {
            await closeStream(parsed.streamId, 0x49);
            return;
          }
          stream.pending.push(parsed.payload.slice());
          stream.pendingBytes += parsed.payload.byteLength;
        } else {
          await stream.writer.write(parsed.payload);
        }
        incomingDataPackets++;
        if (incomingDataPackets % CONTINUE_EVERY === 0) send(continuePacket(parsed.streamId, SEND_WINDOW));
      } else if (parsed.type === 4) {
        await closeStream(parsed.streamId, parsed.reason, false);
      }
    };

    if (wantsV2) {
      // INFO: Wisp v2, minor version 0, no extensions (TCP-only service).
      send(packet(5, 0, Uint8Array.of(2, 0)));
    } else {
      send(continuePacket(0, SEND_WINDOW));
    }
    server.addEventListener("message", event => {
      messageChain = messageChain.then(() => handleMessage(event.data)).catch(() => shutdown(1002, "Invalid Wisp packet"));
    });
    server.addEventListener("close", () => shutdown());
    server.addEventListener("error", () => shutdown(1011, "WebSocket error"));

    const headers = wantsV2 ? { "Sec-WebSocket-Protocol": "wisp-v2" } : {};
    return new Response(null, { status: 101, webSocket: client, headers });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return Response.json({ status: "ok", service: "nero-wisp-worker", transport: "tcp-only", protocol: ["wisp-v1", "wisp-v2"] }, {
        headers: { "Cache-Control": "no-store" }
      });
    }
    if (url.pathname !== "/wisp/") return new Response("Not found", { status: 404 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket upgrade required", { status: 426 });
    }

    const origin = request.headers.get("Origin");
    const allowedOrigins = (env.ALLOWED_ORIGINS || "").split(",").map(value => value.trim()).filter(Boolean);
    if (!origin || !allowedOrigins.includes(origin)) {
      return new Response("Origin not allowed", { status: 403, headers: { "Cache-Control": "no-store" } });
    }

    const clientIp = request.headers.get("CF-Connecting-IP");
    if (!clientIp) return new Response("Client address unavailable", { status: 403 });
    const gateId = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(clientIp))
      .then(bytes => [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join(""));
    const gate = env.WISP_GATE.get(env.WISP_GATE.idFromName(gateId));
    const gateResponse = await gate.fetch("https://gate/acquire", { method: "POST" });
    if (!gateResponse.ok) {
      return new Response("Connection limit reached. Try again shortly.", {
        status: 429, headers: { "Retry-After": "60", "Cache-Control": "no-store" }
      });
    }

    const headers = new Headers(request.headers);
    headers.set("x-nero-gate-id", gateId);
    const forwarded = new Request(request, { headers });
    const id = env.WISP_CONNECTIONS.idFromName(crypto.randomUUID());
    try {
      const response = await env.WISP_CONNECTIONS.get(id).fetch(forwarded);
      if (response.status !== 101) await gate.fetch("https://gate/release", { method: "POST" });
      return response;
    } catch (error) {
      await gate.fetch("https://gate/release", { method: "POST" });
      throw error;
    }
  }
};


export class WispGate {
  constructor(state) { this.state = state; }
  async fetch(request) {
    const key = "wisp:rate";
    const now = Date.now();
    const state = await this.state.storage.get(key) || { active: 0, windowStart: now, attempts: 0 };
    if (new URL(request.url).pathname === "/release") {
      state.active = Math.max(0, state.active - 1);
      await this.state.storage.put(key, state);
      return new Response("released");
    }
    if (now - state.windowStart >= 60_000) {
      state.windowStart = now;
      state.attempts = 0;
    }
    if (state.active >= 4 || state.attempts >= 30) {
      return new Response("rate limited", { status: 429 });
    }
    state.active++;
    state.attempts++;
    await this.state.storage.put(key, state);
    return new Response("acquired");
  }
}
