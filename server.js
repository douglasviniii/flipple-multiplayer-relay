const dgram = require('dgram');
const http = require('http');
const WebSocket = require('ws');

const UDP_PORT = Number(process.env.PORT || 30000);
const HEALTH_PORT = Number(process.env.HEALTH_PORT || 30001);
const HOST = process.env.HOST || '0.0.0.0';
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || 90_000);
// FNET is the protocol emitted by the Android connector. FLVP was used by an
// early relay prototype and remains accepted during the transition so an old
// test client is not disconnected when the relay is upgraded.
const CANONICAL_MAGIC = Buffer.from('FNET');
const LEGACY_MAGIC = Buffer.from('FLVP');
const MAX_SESSION_ID_BYTES = 256;
const MAX_PAYLOAD_BYTES = 65_507;

const MINE_CLASH_PATH = process.env.MINE_CLASH_PATH || '/mineclash';
const MINE_CLASH_TICK_MS = Number(process.env.MINE_CLASH_TICK_MS || 50);
const MINE_CLASH_SNAPSHOT_MS = Number(process.env.MINE_CLASH_SNAPSHOT_MS || 50);
const MINE_CLASH_IDLE_TTL_MS = Number(process.env.MINE_CLASH_IDLE_TTL_MS || 3 * 60_000);
const MINE_CLASH_MATCH_LIMIT_MS = Number(process.env.MINE_CLASH_MATCH_LIMIT_MS || 10 * 60_000);
const MINE_CLASH_SUDDEN_DEATH_MS = Number(process.env.MINE_CLASH_SUDDEN_DEATH_MS || 30_000);
const TOKEN_UNIT_SCALE = 100;
const MINE_CLASH_PRIZE_UNITS = 10 * TOKEN_UNIT_SCALE;

let admin = null;
let firestore = null;
try {
  admin = require('firebase-admin');
  if (!admin.apps.length) {
    admin.initializeApp({
      databaseURL: process.env.FIREBASE_DATABASE_URL || 'https://delvind.firebaseio.com',
    });
  }
  firestore = admin.firestore();
  firestore.settings({ databaseId: process.env.FIRESTORE_DATABASE_ID || 'bett' });
  console.log('Firebase Admin ready for MineClash authoritative server');
} catch (error) {
  console.warn('Firebase Admin unavailable. MineClash will run without Firestore persistence:', error.message);
}

const socket = dgram.createSocket('udp4');
const sessions = new Map();
let receivedFrames = 0;
let forwardedFrames = 0;
let rejectedFrames = 0;

function endpointKey(remote) {
  return `${remote.address}:${remote.port}`;
}

function getSession(id) {
  let session = sessions.get(id);
  if (!session) {
    session = {
      host: null,
      guests: new Map(),
      updatedAt: Date.now(),
    };
    sessions.set(id, session);
  }
  session.updatedAt = Date.now();
  return session;
}

function parseFrame(buffer) {
  if (buffer.length < 10) return null;
  const magic = buffer.subarray(0, 4);
  if (!magic.equals(CANONICAL_MAGIC) && !magic.equals(LEGACY_MAGIC)) return null;
  const role = buffer.readUInt8(5);
  const sessionSize = buffer.readUInt16BE(6);
  if (![1, 2].includes(role) || sessionSize <= 0 || sessionSize > MAX_SESSION_ID_BYTES) return null;
  const payloadSizeOffset = 8 + sessionSize;
  if (buffer.length < payloadSizeOffset + 2) return null;
  const sessionId = buffer.subarray(8, payloadSizeOffset).toString('utf8');
  const payloadSize = buffer.readUInt16BE(payloadSizeOffset);
  const payloadOffset = payloadSizeOffset + 2;
  if (!sessionId || payloadSize <= 0 || payloadSize > MAX_PAYLOAD_BYTES || buffer.length !== payloadOffset + payloadSize) return null;
  return {
    role,
    sessionId,
    payload: buffer.subarray(payloadOffset, payloadOffset + payloadSize),
  };
}

function send(remote, payload) {
  socket.send(payload, remote.port, remote.address);
  forwardedFrames += 1;
}

socket.on('message', (message, remote) => {
  const frame = parseFrame(message);
  if (!frame) {
    rejectedFrames += 1;
    return;
  }
  receivedFrames += 1;
  const session = getSession(frame.sessionId);
  const key = endpointKey(remote);

  if (frame.role === 1) {
    session.host = { address: remote.address, port: remote.port, key };
    for (const guest of session.guests.values()) send(guest, message);
    return;
  }

  session.guests.set(key, { address: remote.address, port: remote.port, key, updatedAt: Date.now() });
  if (session.host) send(session.host, message);
});

setInterval(() => {
  const now = Date.now();
  for (const [sessionId, session] of sessions.entries()) {
    for (const [key, guest] of session.guests.entries()) {
      if (now - guest.updatedAt > SESSION_TTL_MS) session.guests.delete(key);
    }
    if (now - session.updatedAt > SESSION_TTL_MS && session.guests.size === 0) {
      sessions.delete(sessionId);
    }
  }
}, 30_000).unref();

socket.on('listening', () => {
  const address = socket.address();
  console.log(`Flipple LAN relay listening on ${address.address}:${address.port}/udp`);
});

const cardCatalog = {
  Brucraft: { cost: 4, hp: 850, damage: 110, speed: 0.025, range: 0.19, ranged: true, count: 1, attackCooldown: 1 },
  Tcreep: { cost: 5, hp: 550, damage: 650, speed: 0.029, range: 0.035, ranged: false, count: 1, explode: true, attackCooldown: 0.1 },
  Blockstone: { cost: 7, hp: 1400, damage: 300, speed: 0.020, range: 0.035, ranged: false, count: 1, towerOnly: true, attackCooldown: 1.5 },
  zOGlobins: { cost: 3, hp: 250, damage: 55, speed: 0.039, range: 0.04, ranged: false, count: 4, attackCooldown: 0.6 },
  Ardons: { cost: 4, hp: 900, damage: 180, speed: 0.027, range: 0.19, ranged: true, count: 1, attackCooldown: 1.5 },
  Steve: { cost: 4, hp: 750, damage: 140, speed: 0.029, range: 0.045, ranged: false, count: 1, attackCooldown: 1.2 },
};

const mineClashRooms = new Map();
let mineClashConnections = 0;
let mineClashMessages = 0;
const mineClashPlayableStatuses = new Set(['waiting', 'countdown', 'in_game']);

function clamp(value, minValue, maxValue) {
  return Math.max(minValue, Math.min(maxValue, value));
}

function distance(a, b) {
  return Math.hypot(a.x - b.x, a.y - b.y);
}

function towerLayout() {
  return {
    blue: [
      { x: 0.24, y: 0.84, maxHp: 2000, hp: 2000, main: false, side: 1, fireTimer: 0 },
      { x: 0.76, y: 0.84, maxHp: 2000, hp: 2000, main: false, side: 1, fireTimer: 0 },
      { x: 0.5, y: 0.94, maxHp: 5000, hp: 5000, main: true, side: 1, fireTimer: 0 },
    ],
    red: [
      { x: 0.24, y: 0.16, maxHp: 2000, hp: 2000, main: false, side: -1, fireTimer: 0 },
      { x: 0.76, y: 0.16, maxHp: 2000, hp: 2000, main: false, side: -1, fireTimer: 0 },
      { x: 0.5, y: 0.06, maxHp: 5000, hp: 5000, main: true, side: -1, fireTimer: 0 },
    ],
  };
}

function createMineClashRoom(roomId) {
  const towers = towerLayout();
  const room = {
    roomId,
    players: [],
    playerNames: {},
    status: 'loading',
    startsAt: Date.now() + 3000,
    clients: new Map(),
    units: [],
    towers,
    cooldowns: new Map(),
    actionIds: new Set(),
    effects: [],
    effectSeq: 0,
    lastTickAt: Date.now(),
    lastSnapshotAt: 0,
    lastSeenAt: Date.now(),
    suddenDeathStartedAt: 0,
    suddenDeathEndsAt: 0,
    finished: false,
    prizeCommitted: false,
    loadingPromise: null,
  };
  mineClashRooms.set(roomId, room);
  return room;
}

function getMineClashRoom(roomId) {
  return mineClashRooms.get(roomId) || createMineClashRoom(roomId);
}

function resetMineClashRuntime(room) {
  room.units = [];
  room.towers = towerLayout();
  room.cooldowns.clear();
  room.actionIds.clear();
  room.effects = [];
  room.effectSeq = 0;
  room.lastTickAt = Date.now();
  room.lastSnapshotAt = 0;
  room.suddenDeathStartedAt = 0;
  room.suddenDeathEndsAt = 0;
  room.finished = false;
  room.prizeCommitted = false;
}

async function hydrateMineClashRoom(room) {
  if (!firestore || room.hydrated) return room;
  if (room.loadingPromise) return room.loadingPromise;
  room.loadingPromise = firestore.collection('mineClashRooms').doc(room.roomId).get()
    .then((snap) => {
      if (!snap.exists) throw new Error('room_not_found');
      const data = snap.data() || {};
      const nextStatus = String(data.status || 'countdown');
      if (room.finished && mineClashPlayableStatuses.has(nextStatus)) {
        resetMineClashRuntime(room);
      }
      room.players = Array.isArray(data.players) ? data.players.filter((item) => typeof item === 'string') : room.players;
      room.playerNames = data.playerNames && typeof data.playerNames === 'object' ? data.playerNames : {};
      room.status = nextStatus;
      room.startsAt = Number(data.startsAt || data.countdownStartedAt || Date.now() + 3000);
      room.suddenDeathStartedAt = Number(data.suddenDeathStartedAtMs || 0);
      room.suddenDeathEndsAt = Number(data.suddenDeathEndsAtMs || 0);
      if (data.towers && typeof data.towers === 'object') {
        room.players.forEach((uid, index) => {
          const values = Array.isArray(data.towers[uid]) ? data.towers[uid] : null;
          if (!values) return;
          const target = index === 0 ? room.towers.blue : room.towers.red;
          target.forEach((tower, towerIndex) => {
            const hp = Number(values[towerIndex]);
            if (Number.isFinite(hp)) tower.hp = clamp(hp, 0, tower.maxHp);
          });
        });
      }
      room.hydrated = true;
      return room;
    })
    .finally(() => {
      room.loadingPromise = null;
    });
  return room.loadingPromise;
}

async function verifyMineClashClient(message) {
  const roomId = String(message.roomId || '').trim();
  const uid = String(message.uid || '').trim();
  if (!roomId || !uid) throw new Error('missing_room_or_uid');
  // Authentication must fail closed. Running without Firebase credentials is
  // valid for the LAN relay, but must never turn MineClash into an anonymous
  // websocket that accepts a caller-provided uid.
  if (!firestore || !admin) throw new Error('authentication_unavailable');
  const token = String(message.token || '').trim();
  if (!token) throw new Error('missing_token');
  const decoded = await admin.auth().verifyIdToken(token);
  if (decoded.uid !== uid) throw new Error('token_uid_mismatch');
  return { roomId, uid };
}

function playerSide(room, uid) {
  return room.players.indexOf(uid) === 0 ? 1 : -1;
}

function ownerForSide(room, side) {
  return side === 1 ? room.players[0] || '' : room.players[1] || '';
}

function towersForSide(room, side) {
  return side === 1 ? room.towers.blue : room.towers.red;
}

function enemyTowersForUnit(room, unit) {
  return unit.side === 1 ? room.towers.red : room.towers.blue;
}

function towerHealthTotal(towers) {
  return towers.reduce((sum, tower) => sum + Math.max(0, Number(tower.hp) || 0), 0);
}

function aliveUnitHealthForSide(room, side) {
  return room.units
    .filter((unit) => unit.side === side && unit.hp > 0)
    .reduce((sum, unit) => sum + Math.max(0, Number(unit.hp) || 0), 0);
}

function suddenDeathWinnerSide(room) {
  const blueTotal = towerHealthTotal(room.towers.blue);
  const redTotal = towerHealthTotal(room.towers.red);
  if (blueTotal !== redTotal) return blueTotal > redTotal ? 1 : -1;
  const blueMain = room.towers.blue.find((tower) => tower.main)?.hp || 0;
  const redMain = room.towers.red.find((tower) => tower.main)?.hp || 0;
  if (blueMain !== redMain) return blueMain > redMain ? 1 : -1;
  const blueUnits = aliveUnitHealthForSide(room, 1);
  const redUnits = aliveUnitHealthForSide(room, -1);
  if (blueUnits !== redUnits) return blueUnits > redUnits ? 1 : -1;
  return 1;
}

function sendJson(ws, payload) {
  if (ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify(payload));
}

function broadcastRoom(room, payload) {
  const raw = JSON.stringify(payload);
  for (const client of room.clients.values()) {
    if (client.ws.readyState === WebSocket.OPEN) client.ws.send(raw);
  }
}

function effectiveRange(card) {
  if (card.ranged && (card.name === 'Brucraft' || card.name === 'Ardons')) return 0.19;
  return Math.max(card.range || 0.04, card.ranged ? 0.06 : 0.04);
}

function deployUnit(room, uid, cardName, xPct, yPct) {
  const card = cardCatalog[cardName];
  if (!card || room.finished) return;
  const side = playerSide(room, uid);
  if (![1, -1].includes(side)) return;
  let y = side === 1 ? yPct : 1 - yPct;
  y = side === 1 ? clamp(y, 0.52, 0.96) : clamp(y, 0.04, 0.48);
  const x = clamp(xPct, 0.05, 0.95);
  const count = card.count || 1;
  for (let index = 0; index < count; index += 1) {
    const angle = (index * Math.PI * 2) / count;
    const spread = count > 1 ? 0.022 : 0.012;
    room.units.push({
      id: `${Date.now()}_${room.units.length}_${index}`,
      cardName,
      card,
      ownerId: uid,
      side,
      x: clamp(x + Math.cos(angle) * spread, 0.03, 0.97),
      y: clamp(y + Math.sin(angle) * spread, 0.03, 0.97),
      hp: card.hp,
      attackTimer: 0,
    });
  }
}

function addEffect(room, type, payload) {
  room.effects.push({
    id: `${type}_${Date.now()}_${room.effectSeq++}`,
    type,
    ...payload,
    expiresAt: Date.now() + 550,
  });
  if (room.effects.length > 48) room.effects.splice(0, room.effects.length - 48);
}

function targetEnemyUnit(room, unit, aggroOnly) {
  if (unit.card.towerOnly) return null;
  const allowedRange = aggroOnly ? Math.max(effectiveRange(unit.card), 0.105) : effectiveRange(unit.card);
  let best = null;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (const target of room.units) {
    if (target === unit || target.side === unit.side || target.hp <= 0) continue;
    const d = distance(unit, target);
    if (d <= allowedRange && d < bestDistance) {
      best = target;
      bestDistance = d;
    }
  }
  return best;
}

function canTargetTower(room, unit) {
  if (!unit.card.ranged) return true;
  const inEnemyTerritory = unit.side === 1 ? unit.y < 0.5 : unit.y > 0.5;
  if (!inEnemyTerritory) return false;
  return targetEnemyUnit(room, unit, true) == null;
}

function targetTower(room, unit) {
  if (!canTargetTower(room, unit)) return null;
  const targets = enemyTowersForUnit(room, unit);
  let bestSideTower = null;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (const tower of targets) {
    if (tower.main || tower.hp <= 0) continue;
    const d = Math.hypot(unit.x - tower.x, unit.y - tower.y);
    if (d < bestDistance) {
      bestSideTower = tower;
      bestDistance = d;
    }
  }
  return bestSideTower || targets.find((tower) => tower.main && tower.hp > 0) || null;
}

function bridgeWaypoint(unit, tx, ty) {
  const riverTop = 0.485;
  const riverBottom = 0.515;
  const crossing = (unit.y < riverTop && ty > riverBottom) ||
    (unit.y > riverBottom && ty < riverTop) ||
    (unit.y >= riverTop && unit.y <= riverBottom);
  if (!crossing) return { x: tx, y: ty };
  const bridgeX = Math.abs(unit.x - 0.32) < Math.abs(unit.x - 0.68) ? 0.32 : 0.68;
  const approachY = unit.y < 0.5 ? riverTop - 0.018 : riverBottom + 0.018;
  if (Math.abs(unit.x - bridgeX) < 0.045) return { x: bridgeX, y: ty };
  return { x: bridgeX, y: approachY };
}

function moveUnit(unit, tx, ty, dt) {
  const waypoint = bridgeWaypoint(unit, tx, ty);
  const d = Math.max(0.001, Math.hypot(unit.x - waypoint.x, unit.y - waypoint.y));
  unit.x = clamp(unit.x + ((waypoint.x - unit.x) / d) * unit.card.speed * dt, 0.02, 0.98);
  unit.y = clamp(unit.y + ((waypoint.y - unit.y) / d) * unit.card.speed * dt, 0.02, 0.98);
  const inRiver = unit.y >= 0.485 && unit.y <= 0.515;
  const onBridge = Math.abs(unit.x - 0.32) < 0.055 || Math.abs(unit.x - 0.68) < 0.055;
  if (inRiver && !onBridge) unit.y = unit.side === 1 ? 0.517 : 0.483;
}

function attackUnit(room, unit, target) {
  if (unit.attackTimer > 0) return;
  if (unit.card.explode) {
    explodeAt(room, unit, target.x, target.y);
    return;
  }
  target.hp -= unit.card.damage;
  if (unit.cardName === 'Brucraft') addEffect(room, 'fire', { fromX: unit.x, fromY: unit.y, toX: target.x, toY: target.y });
  if (unit.cardName === 'Ardons') addEffect(room, 'arrow', { fromX: unit.x, fromY: unit.y, toX: target.x, toY: target.y });
  unit.attackTimer = unit.card.attackCooldown;
}

function attackTower(room, unit, tower) {
  if (unit.attackTimer > 0) return;
  if (unit.card.explode) {
    explodeAt(room, unit, tower.x, tower.y, tower);
    return;
  }
  tower.hp = clamp(tower.hp - unit.card.damage, 0, tower.maxHp);
  if (unit.cardName === 'Brucraft') addEffect(room, 'fire', { fromX: unit.x, fromY: unit.y, toX: tower.x, toY: tower.y });
  if (unit.cardName === 'Ardons') addEffect(room, 'arrow', { fromX: unit.x, fromY: unit.y, toX: tower.x, toY: tower.y });
  unit.attackTimer = unit.card.attackCooldown;
}

function explodeAt(room, unit, x, y, directTower = null) {
  addEffect(room, 'explosion', { x, y, radius: 0.06 });
  for (const target of room.units) {
    if (target.side === unit.side || target.hp <= 0) continue;
    if (Math.hypot(target.x - x, target.y - y) <= 0.07) target.hp -= unit.card.damage;
  }
  for (const tower of enemyTowersForUnit(room, unit)) {
    if (tower.hp <= 0) continue;
    if (tower === directTower || Math.hypot(tower.x - x, tower.y - y) <= 0.09) {
      tower.hp = clamp(tower.hp - unit.card.damage, 0, tower.maxHp);
    }
  }
  unit.hp = 0;
  unit.attackTimer = unit.card.attackCooldown;
}

function updateUnits(room, dt) {
  for (const unit of room.units) {
    if (unit.hp <= 0) continue;
    unit.attackTimer -= dt;
    const enemy = targetEnemyUnit(room, unit, false);
    const tower = targetTower(room, unit);
    const towerDistance = tower ? Math.hypot(unit.x - tower.x, unit.y - tower.y) : Number.POSITIVE_INFINITY;
    if (enemy) {
      attackUnit(room, unit, enemy);
    } else if (tower && towerDistance <= effectiveRange(unit.card) + 0.025) {
      attackTower(room, unit, tower);
    } else {
      const chase = targetEnemyUnit(room, unit, true);
      moveUnit(unit, chase?.x ?? tower?.x ?? 0.5, chase?.y ?? tower?.y ?? (unit.side === 1 ? 0.05 : 0.95), dt);
    }
  }
  room.units = room.units.filter((unit) => unit.hp > 0);
}

function updateTowerFire(room, dt) {
  for (const tower of [...room.towers.blue, ...room.towers.red]) {
    if (tower.hp <= 0) continue;
    tower.fireTimer -= dt;
    if (tower.fireTimer > 0) continue;
    let best = null;
    let bestDistance = Number.POSITIVE_INFINITY;
    for (const unit of room.units) {
      if (unit.side === tower.side || unit.hp <= 0) continue;
      const inTerritory = tower.side === 1 ? unit.y > 0.5 : unit.y < 0.5;
      if (!inTerritory) continue;
      const d = Math.hypot(tower.x - unit.x, tower.y - unit.y);
      if (d <= 0.12 && d < bestDistance) {
        best = unit;
        bestDistance = d;
      }
    }
    if (best) {
      best.hp -= 5;
      addEffect(room, 'arrow', { fromX: tower.x, fromY: tower.y, toX: best.x, toY: best.y });
      tower.fireTimer = 1;
    }
  }
}

function statePayload(room, now) {
  const towers = {};
  room.players.forEach((uid, index) => {
    const source = index === 0 ? room.towers.blue : room.towers.red;
    towers[uid] = source.map((tower) => Math.round(tower.hp));
  });
  room.effects = room.effects.filter((effect) => effect.expiresAt > now);
  return {
    type: 'state',
    roomId: room.roomId,
    status: room.status,
    updatedAtMs: now,
    serverAuthoritative: true,
    suddenDeath: room.suddenDeathStartedAt > 0 && now < room.suddenDeathEndsAt && !room.finished,
    suddenDeathStartedAtMs: room.suddenDeathStartedAt || null,
    suddenDeathEndsAtMs: room.suddenDeathEndsAt || null,
    units: room.units.slice(0, 80).map((unit) => ({
      id: unit.id,
      card: unit.cardName,
      ownerId: unit.ownerId,
      xPct: Number(unit.x.toFixed(4)),
      yPct: Number(unit.y.toFixed(4)),
      hp: Math.max(0, Math.round(unit.hp)),
      attackTimer: Number(Math.max(0, unit.attackTimer).toFixed(3)),
    })),
    towers,
    effects: room.effects.slice(-24).map((effect) => {
      const { expiresAt, ...payload } = effect;
      return payload;
    }),
  };
}

async function markRoomInGame(room) {
  if (room.status === 'in_game' || !firestore) return;
  room.status = 'in_game';
  await firestore.collection('mineClashRooms').doc(room.roomId).set({
    status: 'in_game',
    startedAt: admin.firestore.FieldValue.serverTimestamp(),
    updatedAt: admin.firestore.FieldValue.serverTimestamp(),
  }, { merge: true }).catch((error) => {
    console.warn('MineClash in_game write failed:', room.roomId, error.message);
  });
}

async function finishRoom(room, winnerSide) {
  if (room.finished) return;
  room.finished = true;
  room.status = 'finished';
  const winnerId = ownerForSide(room, winnerSide);
  const winnerSideForClient = winnerSide;
  broadcastRoom(room, {
    type: 'finished',
    roomId: room.roomId,
    status: 'finished',
    winnerId,
    winnerSide: winnerSideForClient,
    updatedAtMs: Date.now(),
  });
  if (!firestore || !winnerId || room.prizeCommitted) return;
  room.prizeCommitted = true;
  const roomRef = firestore.collection('mineClashRooms').doc(room.roomId);
  const winnerRef = firestore.collection('users').doc(winnerId);
  await firestore.runTransaction(async (tx) => {
    const roomSnap = await tx.get(roomRef);
    const data = roomSnap.exists ? roomSnap.data() || {} : {};
    if (data.prizePaid === true) return;
    tx.set(winnerRef, {
      balance: admin.firestore.FieldValue.increment(MINE_CLASH_PRIZE_UNITS),
      mineClashWins: admin.firestore.FieldValue.increment(1),
      mineClashPrizeUnits: admin.firestore.FieldValue.increment(MINE_CLASH_PRIZE_UNITS),
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    }, { merge: true });
    tx.set(roomRef, {
      status: 'finished',
      winnerId,
      winnerSide: winnerSideForClient,
      prizePaid: true,
      prizePaidUnits: MINE_CLASH_PRIZE_UNITS,
      finishedAtMs: Date.now(),
      finishedAt: admin.firestore.FieldValue.serverTimestamp(),
      prizePaidAt: admin.firestore.FieldValue.serverTimestamp(),
      suddenDeathActive: false,
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      serverAuthoritative: true,
    }, { merge: true });
    tx.set(firestore.collection('transactions').doc(), {
      userId: winnerId,
      amount: MINE_CLASH_PRIZE_UNITS,
      amountTokens: MINE_CLASH_PRIZE_UNITS / TOKEN_UNIT_SCALE,
      type: 'mine_clash_prize',
      reason: 'Premio MineClash',
      roomId: room.roomId,
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      source: 'mineclash_authoritative_server',
    });
  }).catch((error) => {
    room.prizeCommitted = false;
    console.warn('MineClash finish transaction failed:', room.roomId, error.message);
  });
}

async function startSuddenDeath(room, now) {
  if (room.suddenDeathStartedAt || room.finished) return;
  room.suddenDeathStartedAt = now;
  room.suddenDeathEndsAt = now + MINE_CLASH_SUDDEN_DEATH_MS;
  broadcastRoom(room, statePayload(room, now));
  if (!firestore) return;
  await firestore.collection('mineClashRooms').doc(room.roomId).set({
    suddenDeathActive: true,
    suddenDeathStartedAtMs: room.suddenDeathStartedAt,
    suddenDeathEndsAtMs: room.suddenDeathEndsAt,
    updatedAt: admin.firestore.FieldValue.serverTimestamp(),
    serverAuthoritative: true,
  }, { merge: true }).catch((error) => {
    console.warn('MineClash sudden death write failed:', room.roomId, error.message);
  });
}

function tickMineClashRoom(room, now) {
  const dt = clamp((now - room.lastTickAt) / 1000, 0, 0.08);
  room.lastTickAt = now;
  if (room.finished || room.players.length < 2) return;
  if (room.startsAt && now < room.startsAt) {
    if (now - room.lastSnapshotAt >= 500) {
      room.lastSnapshotAt = now;
      broadcastRoom(room, statePayload(room, now));
    }
    return;
  }
  if (room.status !== 'in_game') markRoomInGame(room);
  if (room.startsAt && now - room.startsAt >= MINE_CLASH_MATCH_LIMIT_MS) {
    finishRoom(room, suddenDeathWinnerSide(room));
    return;
  }
  updateUnits(room, dt);
  updateTowerFire(room, dt);
  const redMain = room.towers.red.find((tower) => tower.main);
  const blueMain = room.towers.blue.find((tower) => tower.main);
  if (redMain && redMain.hp <= 0) finishRoom(room, 1);
  if (blueMain && blueMain.hp <= 0) finishRoom(room, -1);
  if (!room.finished && room.suddenDeathEndsAt && now >= room.suddenDeathEndsAt) {
    finishRoom(room, suddenDeathWinnerSide(room));
  }
  if (now - room.lastSnapshotAt >= MINE_CLASH_SNAPSHOT_MS) {
    room.lastSnapshotAt = now;
    broadcastRoom(room, statePayload(room, now));
  }
}

function handleMineClashCard(room, client, message) {
  if (!room.players.includes(client.uid) || client.spectator) return;
  const actionId = String(message.actionId || '').slice(0, 120);
  if (!actionId || room.actionIds.has(actionId)) return;
  const cardName = String(message.card || '');
  const card = cardCatalog[cardName];
  if (!card) return;
  const now = Date.now();
  if (room.startsAt && now < room.startsAt) return;
  const playerCooldowns = room.cooldowns.get(client.uid) || {};
  if (Number(playerCooldowns[cardName] || 0) > now) return;
  playerCooldowns[cardName] = now + card.cost * 1000;
  room.cooldowns.set(client.uid, playerCooldowns);
  room.actionIds.add(actionId);
  if (room.actionIds.size > 600) room.actionIds.clear();
  deployUnit(room, client.uid, cardName, Number(message.xPct), Number(message.yPct));
}

async function joinMineClash(ws, message) {
  const { roomId, uid } = await verifyMineClashClient(message);
  const room = getMineClashRoom(roomId);
  if (room.finished) room.hydrated = false;
  await hydrateMineClashRoom(room);
  const spectator = message.spectator === true;
  if (room.players.length < 2 && Array.isArray(message.players)) {
    room.players = message.players.filter((item) => typeof item === 'string').slice(0, 2);
  }
  if (!room.players.includes(uid) && !spectator) throw new Error('not_a_room_player');
  const client = { ws, uid, spectator, joinedAt: Date.now(), roomId };
  room.clients.set(ws, client);
  room.lastSeenAt = Date.now();
  sendJson(ws, {
    type: 'joined',
    roomId,
    uid,
    players: room.players,
    startsAt: room.startsAt,
    serverAuthoritative: true,
  });
  broadcastRoom(room, statePayload(room, Date.now()));
}

function removeMineClashClient(ws) {
  for (const room of mineClashRooms.values()) {
    if (room.clients.delete(ws)) room.lastSeenAt = Date.now();
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [roomId, room] of mineClashRooms.entries()) {
    if (room.clients.size === 0 && now - room.lastSeenAt > MINE_CLASH_IDLE_TTL_MS) {
      mineClashRooms.delete(roomId);
      continue;
    }
    tickMineClashRoom(room, now);
  }
}, MINE_CLASH_TICK_MS).unref();

const healthServer = http.createServer((request, response) => {
  if (request.url !== '/health') {
    response.writeHead(404);
    response.end('not found');
    return;
  }
  const body = JSON.stringify({
    ok: true,
    udpPort: UDP_PORT,
    websocketPath: MINE_CLASH_PATH,
    lanSessions: sessions.size,
    mineClashRooms: mineClashRooms.size,
    mineClashConnections,
    mineClashMessages,
    firebaseAdmin: Boolean(firestore),
    receivedFrames,
    forwardedFrames,
    rejectedFrames,
    protocol: CANONICAL_MAGIC.toString('ascii'),
    legacyProtocolAccepted: LEGACY_MAGIC.toString('ascii'),
    uptimeSeconds: Math.round(process.uptime()),
  });
  response.writeHead(200, { 'Content-Type': 'application/json' });
  response.end(body);
});

const wsServer = new WebSocket.Server({ noServer: true });

healthServer.on('upgrade', (request, networkSocket, head) => {
  const path = (request.url || '').split('?')[0];
  if (path !== MINE_CLASH_PATH) {
    networkSocket.destroy();
    return;
  }
  wsServer.handleUpgrade(request, networkSocket, head, (ws) => {
    wsServer.emit('connection', ws, request);
  });
});

wsServer.on('connection', (ws) => {
  mineClashConnections += 1;
  ws.on('message', async (raw) => {
    mineClashMessages += 1;
    let message = null;
    try {
      message = JSON.parse(String(raw));
      if (message.type === 'join') {
        await joinMineClash(ws, message);
        return;
      }
      const client = [...mineClashRooms.values()]
        .map((room) => room.clients.get(ws))
        .find(Boolean);
      if (!client) throw new Error('not_joined');
      const room = mineClashRooms.get(client.roomId);
      if (!room) throw new Error('room_not_loaded');
      room.lastSeenAt = Date.now();
      if (message.type === 'card') handleMineClashCard(room, client, message);
      if (message.type === 'ping') sendJson(ws, { type: 'pong', now: Date.now() });
    } catch (error) {
      sendJson(ws, { type: 'error', message: error.message || 'invalid_message' });
    }
  });
  ws.on('close', () => removeMineClashClient(ws));
  ws.on('error', () => removeMineClashClient(ws));
});

healthServer.listen(HEALTH_PORT, HOST, () => {
  console.log(`Flipple relay health/ws listening on ${HOST}:${HEALTH_PORT} (${MINE_CLASH_PATH})`);
});

socket.bind(UDP_PORT, HOST);
