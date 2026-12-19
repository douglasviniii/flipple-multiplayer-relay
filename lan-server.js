const dgram = require('dgram');
const http = require('http');

const UDP_PORT = numberFromEnv('PORT', 30000, 1, 65_535);
const HEALTH_PORT = numberFromEnv('HEALTH_PORT', 30001, 1, 65_535);
const HOST = process.env.HOST || '0.0.0.0';
const SESSION_TTL_MS = numberFromEnv('SESSION_TTL_MS', 30_000, 10_000, 300_000);
const MAX_SESSIONS = numberFromEnv('MAX_SESSIONS', 2_000, 1, 50_000);
const MAX_GUESTS_PER_SESSION = numberFromEnv('MAX_GUESTS_PER_SESSION', 16, 1, 100);
const MAX_PACKETS_PER_SECOND = numberFromEnv('MAX_PACKETS_PER_SECOND', 120, 10, 5_000);
const CANONICAL_MAGIC = Buffer.from('FNET');
const LEGACY_MAGIC = Buffer.from('FLVP');
const MAX_SESSION_ID_BYTES = 256;
const MAX_PAYLOAD_BYTES = 65_507;
const ROLE_HOST = 1;
const ROLE_GUEST = 2;

const socket = dgram.createSocket('udp4');
const sessions = new Map();
const rates = new Map();
const startedAt = Date.now();
const counters = {
  received: 0,
  forwarded: 0,
  rejected: 0,
  rateLimited: 0,
  sendErrors: 0,
};

function numberFromEnv(name, fallback, min, max) {
  const value = Number(process.env[name] || fallback);
  if (!Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function endpointKey(remote) {
  return `${remote.address}:${remote.port}`;
}

function parseFrame(buffer) {
  if (buffer.length < 10) return null;
  const magic = buffer.subarray(0, 4);
  if (!magic.equals(CANONICAL_MAGIC) && !magic.equals(LEGACY_MAGIC)) return null;
  const version = buffer.readUInt8(4);
  const role = buffer.readUInt8(5);
  const sessionSize = buffer.readUInt16BE(6);
  if (version !== 1 || ![ROLE_HOST, ROLE_GUEST].includes(role)) return null;
  if (sessionSize <= 0 || sessionSize > MAX_SESSION_ID_BYTES) return null;
  const payloadSizeOffset = 8 + sessionSize;
  if (buffer.length < payloadSizeOffset + 2) return null;
  const sessionId = buffer.subarray(8, payloadSizeOffset).toString('utf8').trim();
  const payloadSize = buffer.readUInt16BE(payloadSizeOffset);
  const payloadOffset = payloadSizeOffset + 2;
  if (!sessionId || payloadSize <= 0 || payloadSize > MAX_PAYLOAD_BYTES) return null;
  if (buffer.length !== payloadOffset + payloadSize) return null;
  return { role, sessionId };
}

function isRateLimited(address) {
  const nowSecond = Math.floor(Date.now() / 1_000);
  const current = rates.get(address);
  if (!current || current.second !== nowSecond) {
    rates.set(address, { second: nowSecond, count: 1 });
    return false;
  }
  current.count += 1;
  return current.count > MAX_PACKETS_PER_SECOND;
}

function forward(remote, message) {
  socket.send(message, remote.port, remote.address, (error) => {
    if (error) counters.sendErrors += 1;
  });
  counters.forwarded += 1;
}

socket.on('message', (message, remote) => {
  counters.received += 1;
  if (isRateLimited(remote.address)) {
    counters.rateLimited += 1;
    return;
  }
  const frame = parseFrame(message);
  if (!frame) {
    counters.rejected += 1;
    return;
  }

  const now = Date.now();
  const key = endpointKey(remote);
  let session = sessions.get(frame.sessionId);
  if (!session) {
    if (frame.role !== ROLE_HOST || sessions.size >= MAX_SESSIONS) {
      counters.rejected += 1;
      return;
    }
    session = { host: null, guests: new Map(), updatedAt: now };
    sessions.set(frame.sessionId, session);
  }

  if (frame.role === ROLE_HOST) {
    if (session.host && session.host.key !== key && now - session.host.updatedAt <= SESSION_TTL_MS) {
      counters.rejected += 1;
      return;
    }
    session.host = { address: remote.address, port: remote.port, key, updatedAt: now };
    session.updatedAt = now;
    for (const guest of session.guests.values()) forward(guest, message);
    return;
  }

  if (!session.host || now - session.host.updatedAt > SESSION_TTL_MS) {
    counters.rejected += 1;
    return;
  }
  if (!session.guests.has(key) && session.guests.size >= MAX_GUESTS_PER_SESSION) {
    counters.rejected += 1;
    return;
  }
  session.guests.set(key, { address: remote.address, port: remote.port, key, updatedAt: now });
  session.updatedAt = now;
  forward(session.host, message);
});

socket.on('error', (error) => {
  console.error('UDP relay error:', error.message);
});

const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [sessionId, session] of sessions.entries()) {
    for (const [key, guest] of session.guests.entries()) {
      if (now - guest.updatedAt > SESSION_TTL_MS) session.guests.delete(key);
    }
    const hostExpired = !session.host || now - session.host.updatedAt > SESSION_TTL_MS;
    if (hostExpired || now - session.updatedAt > SESSION_TTL_MS) sessions.delete(sessionId);
  }
  const currentSecond = Math.floor(now / 1_000);
  for (const [address, rate] of rates.entries()) {
    if (rate.second < currentSecond - 2) rates.delete(address);
  }
}, 10_000);
cleanupTimer.unref();

const healthServer = http.createServer((request, response) => {
  if (request.url !== '/health') {
    response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('not found');
    return;
  }
  const body = JSON.stringify({
    ok: true,
    service: 'flipple-multiplayer-relay',
    version: '1.1.0',
    protocol: 'FNET',
    legacyProtocolAccepted: 'FLVP',
    udpPort: UDP_PORT,
    sessions: sessions.size,
    limits: { sessions: MAX_SESSIONS, guestsPerSession: MAX_GUESTS_PER_SESSION },
    counters,
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1_000),
  });
  response.writeHead(200, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  response.end(body);
});

function shutdown(signal) {
  console.log(`Received ${signal}; stopping relay.`);
  clearInterval(cleanupTimer);
  healthServer.close(() => socket.close(() => process.exit(0)));
  setTimeout(() => process.exit(1), 5_000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

healthServer.listen(HEALTH_PORT, HOST, () => {
  console.log(`Health listening on ${HOST}:${HEALTH_PORT}/health`);
});
socket.bind(UDP_PORT, HOST, () => {
  console.log(`Flipple multiplayer relay listening on ${HOST}:${UDP_PORT}/udp`);
});
