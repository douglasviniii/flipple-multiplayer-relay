const dgram = require('dgram');

const relayHost = process.env.RELAY_TEST_HOST || '127.0.0.1';
const relayPort = Number(process.env.RELAY_TEST_PORT || 31000);
const routeId = `relay-test-${process.pid}`;

function frame(magic, role, payload) {
  const route = Buffer.from(routeId);
  const body = Buffer.from(payload);
  const result = Buffer.alloc(10 + route.length + body.length);
  result.write(magic, 0, 4, 'ascii');
  result.writeUInt8(1, 4);
  result.writeUInt8(role, 5);
  result.writeUInt16BE(route.length, 6);
  route.copy(result, 8);
  result.writeUInt16BE(body.length, 8 + route.length);
  body.copy(result, 10 + route.length);
  return result;
}

const host = dgram.createSocket('udp4');
const guest = dgram.createSocket('udp4');
const received = new Set();

host.on('message', (message) => received.add(message.subarray(-5).toString('utf8')));
guest.on('message', (message) => received.add(message.subarray(-4).toString('utf8')));

function close(exitCode) {
  host.close();
  guest.close();
  process.exit(exitCode);
}

host.bind(() => {
  host.send(frame('FNET', 1, 'host'), relayPort, relayHost);
  guest.bind(() => {
    // UDP preserves datagram boundaries, not cross-socket arrival ordering.
    // Give the relay time to register the host before the guest joins.
    setTimeout(() => guest.send(frame('FNET', 2, 'guest'), relayPort, relayHost), 150);
    setTimeout(() => host.send(frame('FLVP', 1, 'host'), relayPort, relayHost), 350);
  });
});

setTimeout(() => {
  const ok = received.has('guest') && received.has('host');
  console.log(JSON.stringify({ ok, received: [...received].sort() }));
  close(ok ? 0 : 1);
}, 1_500);
