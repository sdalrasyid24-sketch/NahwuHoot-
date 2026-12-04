import crypto from 'crypto';
import express from 'express';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { WebSocketServer, WebSocket } from 'ws';

interface PlayerAvatar {
  id: string;
  emoji: string;
  label: string;
  bg: string;
}

interface RoomPlayer {
  id: string;
  name: string;
  avatar: PlayerAvatar;
  score: number;
  lastDelta: number;
  lastBasePoints?: number;
  lastStreakBonus?: number;
  streak: number;
  correctCount: number;
  isBot: boolean;
  currentAnswer: number | string[] | null;
  answerTimeLeft: number;
  skill?: number;
}

interface RoomQuestion {
  type?: 'mcq' | 'tf' | 'arrange';
  q: string;
  arabic: string;
  explanation: string;
  options?: string[];
  correct?: number;
  words?: string[];
  correctOrder?: string[];
  shuffledWords?: string[];
}

interface RoomState {
  pin: string;
  packId: string;
  timePerQuestion: number;
  phase: 'LOBBY' | 'QUESTION' | 'LEADERBOARD' | 'FINAL';
  currentQIndex: number;
  questions: RoomQuestion[];
  players: RoomPlayer[];
  questionStartTime: number;
  timeLeft: number;
}

interface StoredRoom {
  state: RoomState;
  hostSocket: WebSocket | null;
  clients: Set<WebSocket>;
  updatedAt: number;
}

interface ClientMeta {
  pin: string | null;
  role: 'HOST' | 'PLAYER' | null;
  playerId: string | null;
  adminToken: string | null;
}

interface AdminSession {
  username: string;
  expiresAt: number;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PIN_REGEX = /^\d{6}$/;
const ROOM_TTL_MS = 4 * 60 * 60 * 1000; // 4 jam
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 jam
const LOGIN_WINDOW_MS = 5 * 60 * 1000; // 5 menit
const MAX_LOGIN_ATTEMPTS = 15;

// Salted scrypt hash untuk kredensial default jika ADMIN_PASSWORD env tidak disetel
const DEFAULT_ADMIN_USER = 'admin';
const DEFAULT_ADMIN_SALT = 'nahwuhoot_mahad_v1_salt';
const DEFAULT_ADMIN_HASH_HEX =
  'c815e2ad0a3d91f544b774f293794dd4f5b7863c7465db04821ddfa7b1e897f4a495050dc1eeb3b3838105756d23dbb7dc9a2de8510d61789b871705d8cc096f';

const rooms = new Map<string, StoredRoom>();
const clientMeta = new WeakMap<WebSocket, ClientMeta>();
const adminSessions = new Map<string, AdminSession>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function safeEqualHex(aHex: string, bHex: string): boolean {
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function verifyAdminCredentials(username: string, password: string): boolean {
  const expectedUser = (process.env.ADMIN_USERNAME || DEFAULT_ADMIN_USER).trim();
  const userHashA = crypto.createHash('sha256').update(username.trim()).digest('hex');
  const userHashB = crypto.createHash('sha256').update(expectedUser).digest('hex');
  const userMatch = safeEqualHex(userHashA, userHashB);

  const envPassword = process.env.ADMIN_PASSWORD;
  let passMatch = false;
  if (envPassword && envPassword.length > 0) {
    const passHashA = crypto.scryptSync(password, DEFAULT_ADMIN_SALT, 64).toString('hex');
    const passHashB = crypto.scryptSync(envPassword, DEFAULT_ADMIN_SALT, 64).toString('hex');
    passMatch = safeEqualHex(passHashA, passHashB);
  } else {
    const derived = crypto.scryptSync(password, DEFAULT_ADMIN_SALT, 64).toString('hex');
    passMatch = safeEqualHex(derived, DEFAULT_ADMIN_HASH_HEX);
  }

  return userMatch && passMatch;
}

function extractBearerToken(authHeader?: string): string | null {
  if (!authHeader || typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+([a-f0-9]{64})$/i);
  return match ? match[1] : null;
}

function getValidSession(token?: string | null): AdminSession | null {
  if (!token) return null;
  const session = adminSessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    adminSessions.delete(token);
    return null;
  }
  return session;
}

function sendJson(ws: WebSocket | null, data: unknown): void {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(JSON.stringify(data));
  } catch {
    // Abaikan error pengiriman ke koneksi yang sudah terputus
  }
}

function detachClientFromRoom(ws: WebSocket): void {
  const meta = clientMeta.get(ws);
  if (!meta || !meta.pin) return;
  const entry = rooms.get(meta.pin);
  if (entry) {
    entry.clients.delete(ws);
    if (entry.hostSocket === ws) {
      entry.hostSocket = null;
    }
  }
  meta.pin = null;
  meta.role = null;
}

function attachClientToRoom(
  ws: WebSocket,
  pin: string,
  role: 'HOST' | 'PLAYER',
  playerId?: string | null,
  adminToken?: string | null
): StoredRoom | undefined {
  const meta = clientMeta.get(ws) || { pin: null, role: null, playerId: null, adminToken: null };
  if (meta.pin && meta.pin !== pin) {
    detachClientFromRoom(ws);
  }
  const entry = rooms.get(pin);
  if (!entry) return undefined;

  entry.clients.add(ws);
  if (role === 'HOST') {
    entry.hostSocket = ws;
  }
  meta.pin = pin;
  meta.role = role;
  if (playerId !== undefined) {
    meta.playerId = playerId;
  }
  if (adminToken !== undefined) {
    meta.adminToken = adminToken;
  }
  clientMeta.set(ws, meta);
  return entry;
}

function broadcastRoomSync(entry: StoredRoom, exclude?: WebSocket): void {
  const msg = { type: 'ROOM_SYNC', payload: entry.state, ts: Date.now() };
  for (const client of entry.clients) {
    if (client !== exclude && client.readyState === WebSocket.OPEN) {
      sendJson(client, msg);
    }
  }
}

function closeRoomAndKickPlayers(pin: string, reason = 'Sesi kuis telah ditutup oleh Pengajar.'): boolean {
  const entry = rooms.get(pin);
  if (!entry) return false;

  const closeMsg = {
    type: 'ROOM_CLOSED',
    payload: { pin, reason },
    ts: Date.now(),
  };

  for (const client of Array.from(entry.clients)) {
    if (client !== entry.hostSocket && client.readyState === WebSocket.OPEN) {
      sendJson(client, closeMsg);
    }
    const meta = clientMeta.get(client);
    if (meta && meta.pin === pin) {
      meta.pin = null;
      meta.role = null;
    }
  }

  entry.clients.clear();
  entry.hostSocket = null;
  rooms.delete(pin);
  return true;
}

// Bersihkan room & sesi yang sudah kedaluwarsa secara berkala
setInterval(() => {
  const now = Date.now();
  for (const [pin, entry] of rooms.entries()) {
    if (now - entry.updatedAt > ROOM_TTL_MS && entry.clients.size === 0) {
      rooms.delete(pin);
    }
  }
  for (const [token, session] of adminSessions.entries()) {
    if (now > session.expiresAt) {
      adminSessions.delete(token);
    }
  }
  for (const [ip, record] of loginAttempts.entries()) {
    if (now > record.resetAt) {
      loginAttempts.delete(ip);
    }
  }
}, 15 * 60 * 1000);

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Endpoint Login Dosen / Admin (verifikasi khusus di server)
  app.post('/api/admin/login', (req, res) => {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const attempt = loginAttempts.get(clientIp);
    if (attempt && now < attempt.resetAt && attempt.count >= MAX_LOGIN_ATTEMPTS) {
      res.status(429).json({
        ok: false,
        error: 'Terlalu banyak percobaan login. Silakan coba lagi beberapa menit lagi.',
      });
      return;
    }

    const username = typeof req.body?.username === 'string' ? req.body.username : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username.trim() || !password) {
      res.status(400).json({ ok: false, error: 'Username dan password wajib diisi.' });
      return;
    }

    if (!verifyAdminCredentials(username, password)) {
      const nextCount = attempt && now < attempt.resetAt ? attempt.count + 1 : 1;
      loginAttempts.set(clientIp, {
        count: nextCount,
        resetAt: attempt && now < attempt.resetAt ? attempt.resetAt : now + LOGIN_WINDOW_MS,
      });
      res.status(401).json({ ok: false, error: 'Username atau password salah!' });
      return;
    }

    loginAttempts.delete(clientIp);
    const token = crypto.randomBytes(32).toString('hex');
    const cleanUser = username.trim();
    adminSessions.set(token, {
      username: cleanUser,
      expiresAt: now + SESSION_TTL_MS,
    });

    res.json({ ok: true, token, username: cleanUser });
  });

  app.get('/api/admin/session', (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    const session = getValidSession(token);
    if (!session) {
      res.status(401).json({ ok: false });
      return;
    }
    res.json({ ok: true, username: session.username });
  });

  app.post('/api/admin/logout', (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (token) {
      adminSessions.delete(token);
    }
    res.json({ ok: true });
  });

  // Endpoint validasi & ambil state room berdasarkan PIN (untuk perangkat peserta lain)
  app.get('/api/rooms/:pin', (req, res) => {
    const pin = String(req.params.pin || '').trim();
    if (!PIN_REGEX.test(pin)) {
      res.status(400).json({ ok: false, error: 'Format PIN harus 6 digit angka.' });
      return;
    }
    const entry = rooms.get(pin);
    if (!entry) {
      res.status(404).json({ ok: false, error: 'Room tidak ditemukan.' });
      return;
    }
    res.json({ ok: true, room: entry.state });
  });

  // Endpoint HTTP terautentikasi untuk registrasi/sinkronisasi awal room dari Host
  app.post('/api/rooms/:pin/sync', (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!getValidSession(token)) {
      res.status(401).json({ ok: false, error: 'Sesi Pengajar tidak valid. Silakan login kembali.' });
      return;
    }

    const pin = String(req.params.pin || '').trim();
    const room = req.body?.room as RoomState | undefined;
    if (!PIN_REGEX.test(pin) || !room || room.pin !== pin) {
      res.status(400).json({ ok: false, error: 'Data room tidak valid.' });
      return;
    }

    let entry = rooms.get(pin);
    if (!entry) {
      entry = {
        state: room,
        hostSocket: null,
        clients: new Set(),
        updatedAt: Date.now(),
      };
      rooms.set(pin, entry);
    } else {
      entry.state = room;
      entry.updatedAt = Date.now();
    }

    broadcastRoomSync(entry);
    res.json({ ok: true });
  });

  // Endpoint HTTP terautentikasi untuk menutup room & mengeluarkan seluruh peserta
  app.post('/api/rooms/:pin/close', (req, res) => {
    const token = extractBearerToken(req.headers.authorization);
    if (!getValidSession(token)) {
      res.status(401).json({ ok: false, error: 'Sesi Pengajar tidak valid.' });
      return;
    }

    const pin = String(req.params.pin || '').trim();
    if (!PIN_REGEX.test(pin)) {
      res.status(400).json({ ok: false, error: 'Format PIN tidak valid.' });
      return;
    }

    closeRoomAndKickPlayers(pin);
    res.json({ ok: true });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });

  wss.on('connection', (ws) => {
    clientMeta.set(ws, { pin: null, role: null, playerId: null, adminToken: null });

    ws.on('message', (raw) => {
      let msg: { type?: string; payload?: any; token?: string };
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (!msg || typeof msg.type !== 'string') return;

      const { type, payload, token } = msg;

      if (type === 'ROOM_SYNC') {
        const room = payload as RoomState | undefined;
        if (!room || !PIN_REGEX.test(String(room.pin || ''))) return;

        const meta = clientMeta.get(ws);
        const effectiveToken = typeof token === 'string' ? token : meta?.adminToken;
        if (!getValidSession(effectiveToken)) {
          sendJson(ws, {
            type: 'ERROR',
            payload: { message: 'Sesi Pengajar berakhir. Silakan login kembali.' },
          });
          return;
        }

        let entry = rooms.get(room.pin);
        if (!entry) {
          entry = {
            state: room,
            hostSocket: ws,
            clients: new Set([ws]),
            updatedAt: Date.now(),
          };
          rooms.set(room.pin, entry);
        } else {
          entry.state = room;
          entry.updatedAt = Date.now();
        }
        attachClientToRoom(ws, room.pin, 'HOST', null, effectiveToken || null);
        broadcastRoomSync(entry, ws);
        return;
      }

      if (type === 'ROOM_SUBSCRIBE') {
        const pin = String(payload?.pin || '').trim();
        const playerId = payload?.playerId ? String(payload.playerId) : null;
        if (!PIN_REGEX.test(pin)) return;

        const entry = attachClientToRoom(ws, pin, 'PLAYER', playerId);
        if (entry) {
          sendJson(ws, { type: 'ROOM_SYNC', payload: entry.state, ts: Date.now() });
        } else {
          sendJson(ws, {
            type: 'ROOM_CLOSED',
            payload: { pin, reason: 'Room kuis sudah tidak aktif atau telah ditutup oleh Pengajar.' },
            ts: Date.now(),
          });
        }
        return;
      }

      if (type === 'PLAYER_JOIN') {
        const pin = String(payload?.pin || '').trim();
        const player = payload?.player;
        if (!PIN_REGEX.test(pin) || !player || !player.id || !player.name) return;

        const entry = attachClientToRoom(ws, pin, 'PLAYER', String(player.id));
        if (!entry) {
          sendJson(ws, {
            type: 'ROOM_CLOSED',
            payload: { pin, reason: 'Room dengan PIN tersebut sudah ditutup atau tidak ditemukan.' },
          });
          return;
        }
        if (entry.state.phase !== 'LOBBY') {
          sendJson(ws, { type: 'ERROR', payload: { message: 'Game dengan PIN tersebut sudah dimulai atau selesai.' } });
          return;
        }

        const exists = entry.state.players.some((p) => p.id === player.id);
        if (!exists) {
          entry.state.players.push({
            id: String(player.id),
            name: String(player.name).slice(0, 20),
            avatar: player.avatar,
            score: 0,
            lastDelta: 0,
            lastBasePoints: 0,
            lastStreakBonus: 0,
            streak: 0,
            correctCount: 0,
            isBot: false,
            currentAnswer: null,
            answerTimeLeft: 0,
          });
          entry.updatedAt = Date.now();
        }

        if (entry.hostSocket && entry.hostSocket.readyState === WebSocket.OPEN) {
          sendJson(entry.hostSocket, {
            type: 'PLAYER_JOIN',
            payload: { pin, player },
            ts: Date.now(),
          });
        }

        for (const client of entry.clients) {
          if (client !== entry.hostSocket && client.readyState === WebSocket.OPEN) {
            sendJson(client, { type: 'ROOM_SYNC', payload: entry.state, ts: Date.now() });
          }
        }
        return;
      }

      if (type === 'PLAYER_LEAVE') {
        const pin = String(payload?.pin || '').trim();
        const playerId = String(payload?.playerId || '').trim();
        if (!PIN_REGEX.test(pin) || !playerId) return;

        const entry = rooms.get(pin);
        if (!entry) return;

        const prevLen = entry.state.players.length;
        entry.state.players = entry.state.players.filter((p) => p.id !== playerId);
        if (entry.state.players.length !== prevLen) {
          entry.updatedAt = Date.now();
          if (entry.hostSocket && entry.hostSocket.readyState === WebSocket.OPEN) {
            sendJson(entry.hostSocket, {
              type: 'PLAYER_LEAVE',
              payload: { pin, playerId },
              ts: Date.now(),
            });
          }
          for (const client of entry.clients) {
            if (client !== ws && client !== entry.hostSocket && client.readyState === WebSocket.OPEN) {
              sendJson(client, { type: 'ROOM_SYNC', payload: entry.state, ts: Date.now() });
            }
          }
        }
        detachClientFromRoom(ws);
        return;
      }

      if (type === 'PLAYER_ANSWER') {
        const pin = String(payload?.pin || '').trim();
        if (!PIN_REGEX.test(pin)) return;

        const entry = rooms.get(pin);
        if (!entry) return;

        if (entry.hostSocket && entry.hostSocket.readyState === WebSocket.OPEN) {
          sendJson(entry.hostSocket, {
            type: 'PLAYER_ANSWER',
            payload,
            ts: Date.now(),
          });
        }
        return;
      }

      if (type === 'ROOM_CLOSE') {
        const pin = String(payload?.pin || '').trim();
        if (!PIN_REGEX.test(pin)) return;

        const entry = rooms.get(pin);
        const meta = clientMeta.get(ws);
        const effectiveToken = typeof token === 'string' ? token : meta?.adminToken;
        const isAuthorizedHost =
          (entry && entry.hostSocket === ws) || Boolean(getValidSession(effectiveToken));

        if (!isAuthorizedHost) return;

        closeRoomAndKickPlayers(pin);
        detachClientFromRoom(ws);
      }
    });

    ws.on('close', () => {
      detachClientFromRoom(ws);
    });
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const PORT = Number(process.env.PORT) || 3000;
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`NahwuHoot! server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
