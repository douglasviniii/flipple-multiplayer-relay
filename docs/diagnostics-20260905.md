# Incident diagnostics — 2026-09-05

Douglas reported NetherNet join failures for One Block Skyblock (OVERLORD39,
peer 248) and another world. Peer 215 remained authenticated. PostgreSQL shows
the old host advertisement stopped for 120 seconds, closed, then a new world
GUID appeared five seconds later. This does not prove the cause of join failure.
The full relay log for 19:00–19:38 UTC contains no WARN/ERROR for 215/248/251;
603 size warnings target peer 250, a different player. Do not misattribute them.

The existing info log proves authentication only, not successful gameplay.
New optional flags/environment variables enable metadata-only flow counters:

- MULTIPLAYER_RELAY_DIAGNOSTIC_PEERS: up to 16 nonzero source peer IDs.
- MULTIPLAYER_RELAY_DIAGNOSTIC_SECONDS: 1–3600 seconds, default 1800.
- Disabled by default; expires automatically without restarting the relay.
- Flush every 10 seconds and on disconnect. At most 16 destination buckets per
  selected connection. Counters are received valid routed frames, accepted QUIC
  sends, missing peers, oversize drops, send errors, maximum frame length and last
  negotiated destination limit. An accepted send is NOT proof of game receipt.
- No game payload, token, private key, or authentication content is logged.

Routing, MTU, authentication, ticket renewal and wire format are unchanged.
The second diagnostic revision also counts up to 32 distinct IPv4/UDP header
tuples per selected connection per interval, with one aggregate omitted count.
It retains original source IP, destination IP and ports before normalization,
but only records frames that pass the existing routing validation. No UDP
payload, ICE credentials or game content is inspected or logged. This is to
compare physical source addresses with the authenticated virtual address.
Validate cargo fmt --check, cargo test --locked --all-targets and cargo clippy
--locked --all-targets -- -D warnings on Windows and Linux. The three-peer
integration test runs with diagnostics enabled.

Deployment must stage a separate binary volume and retain the original compose
configuration/binary volume. Changing the relay process briefly reconnects
multiplayer clients; do not restart LiveKit, streaming, PostgreSQL or the VPS.
Rollback means restoring the original relay compose volume/configuration, not
deleting or overwriting the original binary. Temporary collectors/builders must
not mount the production binary writable and must be removed after evidence is saved.
