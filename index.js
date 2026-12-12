"use strict";
//
// AlphaSender Ready — отдельный сервер под мини-расширение "AlphaSender
// Ready" (кнопка "Ready to work"). Та же архитектура, что у основного
// AlphaSender-сервера (auth + WS-туннель для fetch через браузер оператора +
// JSON API), но полностью независимая установка: свои пользователи, свой
// JWT_SECRET/ENCRYPTION_KEY, свой диск с данными. Раньше это была общая часть
// основного сервера (со scope "main"/"ready" на одном аккаунте) — заказчик
// захотел раздавать расширения по отдельности разным операторам, поэтому
// общий сервер с переключением по scope больше не подходит: тут всегда один
// тип клиента (Ready), сессия — обычная, одна на пользователя.

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const http = require("http");
const { WebSocketServer } = require("ws");
const { randomUUID } = crypto;

const app = express();
const PORT = process.env.PORT || 3738;
const JWT_SECRET =
  process.env.JWT_SECRET || "alphasender-ready-secret-change-in-production";
const USERS_FILE = path.join(process.env.DATA_DIR || path.join(__dirname, "data"), "users.json");
const MIN_EXT_VERSION = "3.2";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function extVersionOk(ver) {
  if (!ver) return false;
  const [ma, mi = 0] = String(ver).split(".").map(Number);
  const [mma, mmi = 0] = MIN_EXT_VERSION.split(".").map(Number);
  if (ma !== mma) return ma > mma;
  return mi >= mmi;
}

function checkExtVersion(req, res, next) {
  if (!extVersionOk(req.headers["x-ext-version"])) {
    return res.status(426).json({
      code: "EXT_OUTDATED",
      error: "Версия расширения устарела. Обновите AlphaSender Ready в chrome://extensions.",
    });
  }
  next();
}

// AES-256-GCM encryption key — derive 32 bytes from the configured secret
const ENC_KEY = crypto
  .createHash("sha256")
  .update(process.env.ENCRYPTION_KEY || "alphasender-ready-default-enc-key")
  .digest();

function encryptText(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [iv.toString("hex"), encrypted.toString("hex"), tag.toString("hex")].join(":");
}

function decryptText(stored) {
  const [ivHex, encHex, tagHex] = stored.split(":");
  const decipher = crypto.createDecipheriv("aes-256-gcm", ENC_KEY, Buffer.from(ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return decipher.update(Buffer.from(encHex, "hex")) + decipher.final("utf8");
}

app.use(cors({ origin: "*" }));
app.use(express.json());

app.get("/", (_req, res) => res.json({ status: "ok", service: "AlphaSender Ready" }));

// ─── User Storage ─────────────────────────────────────────────────────────────

let usersCache = null;

function readUsers() {
  if (usersCache) return usersCache;
  try {
    usersCache = JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
  } catch {
    usersCache = [];
  }
  return usersCache;
}

function writeUsers(users) {
  usersCache = users;
  fs.mkdirSync(path.dirname(USERS_FILE), { recursive: true });
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

async function ensureAdmin() {
  let users = readUsers();
  if (users.length === 0) {
    users.push({
      id: randomUUID(),
      username: "admin",
      name: "Администратор",
      password: await bcrypt.hash("admin123", 10),
      passwordEnc: encryptText("admin123"),
      role: "admin",
      createdAt: new Date().toISOString(),
    });
    console.log("  Создан аккаунт по умолчанию: admin / admin123");
    writeUsers(users);
  }
}

// ─── Auth Middleware ──────────────────────────────────────────────────────────

function authenticate(req, res, next) {
  if (!extVersionOk(req.headers["x-ext-version"])) {
    return res.status(426).json({
      code: "EXT_OUTDATED",
      error: "Версия расширения устарела. Обновите AlphaSender Ready в chrome://extensions.",
    });
  }
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer "))
    return res.status(401).json({ error: "Не авторизован" });
  try {
    const payload = jwt.verify(auth.slice(7), JWT_SECRET);
    const users = readUsers();
    const user = users.find((u) => u.id === payload.id);
    if (!user || user.sessionToken !== payload.sessionToken) {
      return res
        .status(401)
        .json({ code: "SESSION_CONFLICT", error: "Сессия завершена — в аккаунт вошёл другой пользователь." });
    }
    req.user = payload;
    next();
  } catch {
    res.status(401).json({ error: "Токен истёк или недействителен" });
  }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== "admin")
    return res.status(403).json({ error: "Только для администраторов" });
  next();
}

// ─── Auth Routes ──────────────────────────────────────────────────────────────

app.post("/auth/login", checkExtVersion, async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password)
    return res.status(400).json({ error: "Укажите логин и пароль" });

  const users = readUsers();
  const user = users.find((u) => u.username === username);
  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: "Неверный логин или пароль" });
  }

  const sessionToken = randomUUID();
  user.sessionToken = sessionToken;
  writeUsers(users);

  // Закрываем старый WS-туннель этого пользователя — новый логин вытесняет старую сессию
  const staleClients = tunnelClients.get(user.id);
  if (staleClients) {
    for (const staleWs of staleClients) {
      try { staleWs.close(4001, "Session replaced"); } catch {}
    }
    tunnelClients.delete(user.id);
  }
  cancelTunnelWaiters(user.id);

  const token = jwt.sign(
    { id: user.id, username: user.username, name: user.name, role: user.role, sessionToken },
    JWT_SECRET,
    { expiresIn: "7d" },
  );
  res.json({
    token,
    user: { id: user.id, username: user.username, name: user.name, role: user.role },
  });
});

app.get("/auth/me", authenticate, (req, res) => {
  const users = readUsers();
  const user = users.find((u) => u.id === req.user.id);
  if (!user) return res.status(401).json({ error: "Пользователь не найден" });
  res.json({ id: user.id, username: user.username, name: user.name, role: user.role });
});

// ─── Ready / Online Status ("Ready to work") ──────────────────────────────────
//
// In-memory, а не в users.json — это эфемерное "сейчас на смене", а не
// постоянная настройка аккаунта, и как остальные runtime-состояния
// (tunnelClients) не должна переживать перезапуск сервера как "ещё актуальная".
// userId -> { ready: boolean, updatedAt: ISOString, alphaToken: string|null }.
// alphaToken хранится здесь (в памяти, не на диске), ПОКА оператор "на
// смене" — нужен фоновой проверке sender'а каждые 5 минут ниже, у которой
// нет своего попапа, чтобы спросить токен заново. Стирается сразу при
// ready:false. getReadyStatus() ниже НИКОГДА не отдаёт его наружу — только
// внутренний доступ к readyStatus.get(userId) видит alphaToken.
const readyStatus = new Map();

function getReadyStatus(userId) {
  const entry = readyStatus.get(userId);
  if (!entry) return { ready: false, updatedAt: null };
  return { ready: entry.ready, updatedAt: entry.updatedAt };
}

// ─── User Routes ──────────────────────────────────────────────────────────────

app.get("/users", authenticate, adminOnly, (req, res) => {
  const users = readUsers();
  // Белый список полей — явно перечисляем, что можно отдавать, а не
  // вычитаем чувствительные поля по одному.
  res.json(
    users.map(({ id, username, name, role, createdAt }) => {
      const { ready, updatedAt } = getReadyStatus(id);
      return { id, username, name, role, createdAt, ready, readyAt: updatedAt };
    }),
  );
});

app.post("/users", authenticate, adminOnly, async (req, res) => {
  const { username, password, name, role = "user" } = req.body || {};
  if (!username || !password || !name)
    return res.status(400).json({ error: "Укажите имя, логин и пароль" });
  if (!["admin", "user"].includes(role))
    return res.status(400).json({ error: "Роль должна быть admin или user" });

  const users = readUsers();
  if (users.find((u) => u.username === username)) {
    return res.status(409).json({ error: "Пользователь уже существует" });
  }

  const newUser = {
    id: randomUUID(),
    username,
    name,
    password: await bcrypt.hash(password, 10),
    passwordEnc: encryptText(password),
    role,
    createdAt: new Date().toISOString(),
  };
  users.push(newUser);
  writeUsers(users);

  const { password: _, ...safe } = newUser;
  res.status(201).json(safe);
});

app.patch("/users/:id", authenticate, adminOnly, async (req, res) => {
  const { password } = req.body || {};
  if (!password) return res.status(400).json({ error: "Укажите новый пароль" });

  const users = readUsers();
  const user = users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });

  user.password = await bcrypt.hash(password, 10);
  user.passwordEnc = encryptText(password);
  writeUsers(users);
  res.json({ ok: true });
});

app.get("/users/:id/password", authenticate, adminOnly, (req, res) => {
  const users = readUsers();
  const user = users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });
  if (!user.passwordEnc)
    return res.status(404).json({ error: "Пароль недоступен (установлен до обновления системы)" });

  try {
    res.json({ password: decryptText(user.passwordEnc) });
  } catch {
    res.status(500).json({ error: "Не удалось расшифровать пароль" });
  }
});

app.delete("/users/:id", authenticate, adminOnly, (req, res) => {
  const users = readUsers();
  const idx = users.findIndex((u) => u.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "Пользователь не найден" });
  if (users[idx].id === req.user.id)
    return res.status(400).json({ error: "Нельзя удалить свой аккаунт" });

  users.splice(idx, 1);
  writeUsers(users);
  res.json({ ok: true });
});

// ─── WebSocket Tunnel ─────────────────────────────────────────────────────────

function usernameOf(userId) {
  const user = readUsers().find((u) => u.id === userId);
  return user ? user.name || user.username : userId;
}

const ANSI = { reset: "\x1b[0m", cyan: "\x1b[36m", gray: "\x1b[90m", yellow: "\x1b[33m", red: "\x1b[31m" };
function tunnelLog(color, text) {
  console.log(`${color}[Tunnel] ${text}${ANSI.reset}`);
}

const CLOSE_CODE_REASONS = {
  1000: "штатное закрытие",
  1001: "клиент ушёл (вкладка/браузер закрыты)",
  1006: "аварийный обрыв — нет close-фрейма (сеть, сон устройства, прокси)",
  4001: "сессия вытеснена новым логином",
  4002: "не авторизован",
  4003: "устаревшая версия расширения",
};

function closeReasonText(ws, code, reasonBuf) {
  if (ws.zombieKilled) return "не отвечал на ping — зомби-соединение, разорвано сервером";
  const known = CLOSE_CODE_REASONS[code];
  if (known) return known;
  const reasonStr = reasonBuf?.toString().trim();
  return reasonStr ? `код ${code} (${reasonStr})` : `код ${code}`;
}

// Map<userId, Set<ws>> — каждый пользователь через своё расширение
const tunnelClients = new Map();
const tunnelPending = new Map();
// Map<userId, [{resolve, timer}]> — ожидающие подключения расширения
const tunnelReadyWaiters = new Map();

function onTunnelClientConnected(userId) {
  const waiters = tunnelReadyWaiters.get(userId) || [];
  tunnelReadyWaiters.set(userId, []);
  for (const { resolve, timer } of waiters) {
    clearTimeout(timer);
    resolve();
  }
}

function waitForTunnelClient(userId, timeoutMs = 60_000) {
  const userClients = tunnelClients.get(userId);
  if (userClients && userClients.size > 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const waiters = tunnelReadyWaiters.get(userId) || [];
      const idx = waiters.findIndex((e) => e.resolve === resolve);
      if (idx !== -1) waiters.splice(idx, 1);
      reject(new Error("Расширение не подключено. Откройте alpha.date в браузере."));
    }, timeoutMs);
    if (!tunnelReadyWaiters.has(userId)) tunnelReadyWaiters.set(userId, []);
    tunnelReadyWaiters.get(userId).push({ resolve, reject, timer });
  });
}

function cancelTunnelWaiters(userId) {
  const waiters = tunnelReadyWaiters.get(userId) || [];
  tunnelReadyWaiters.set(userId, []);
  for (const { reject, timer } of waiters) {
    clearTimeout(timer);
    reject(new Error("Сессия завершена — другой пользователь вошёл в аккаунт."));
  }
}

// При разрыве сокета — сразу зафейлить запросы, отправленные именно в него,
// вместо того чтобы ждать их собственный таймаут вслепую.
function failPendingForSocket(ws, reasonText) {
  for (const [id, pending] of tunnelPending) {
    if (pending.ws !== ws) continue;
    clearTimeout(pending.timer);
    tunnelPending.delete(id);
    tunnelLog(ANSI.yellow, `Запрос прерван разрывом соединения (${reasonText}): ${pending.path}`);
    pending.reject(new Error(`Соединение разорвано: ${reasonText}`));
  }
}

function tunnelFetch(path, options = {}, userId) {
  const userClients = tunnelClients.get(userId);
  // Берём самое свежее подключение, а не первое попавшееся — при рестарте
  // service worker'а расширения старое соединение может на пару секунд
  // пережить новое, и не должно мешать новым запросам.
  const client = userClients && userClients.size > 0 ? [...userClients].at(-1) : null;
  if (!client) return Promise.reject(new Error("Нет подключённого расширения"));

  const id = randomUUID();
  const timeoutMs = options.timeoutMs || 45_000;

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      tunnelPending.delete(id);
      tunnelLog(ANSI.yellow, `Таймаут (${timeoutMs}мс) у ${usernameOf(userId)} (${userId}): ${path}`);
      reject(new Error(`Tunnel timeout: ${path}`));
    }, timeoutMs);

    tunnelPending.set(id, { resolve, reject, timer, ws: client, path });

    client.send(
      JSON.stringify({
        id,
        action: "fetch",
        path,
        method: options.method || "GET",
        headers: options.headers || {},
        body: options.body || null,
        timeoutMs,
        referer: options.referer || null,
      }),
    );
  });
}

async function smartFetch(path, options, alphaToken, userId) {
  // tunnelWaitMs — отдельно от timeoutMs самого fetch: сколько ждать появления
  // ПОДКЛЮЧЁННОГО расширения, прежде чем вообще пытаться что-то отправить.
  await waitForTunnelClient(userId, options.tunnelWaitMs || 60_000);

  const headers = {
    Authorization: `Bearer ${alphaToken}`,
    // options.contentType — по умолчанию JSON, но /api/sender/create
    // принимает только multipart/form-data (так шлёт сам сайт).
    "Content-Type": options.contentType || "application/json",
    Accept: "application/json, text/plain, */*",
  };

  const result = await tunnelFetch(path, { ...options, headers }, userId);
  if (result.status < 200 || result.status >= 300) {
    const bodySnippet = (result.body || "").slice(0, 300).trim();
    throw new Error(`HTTP ${result.status} на ${path}${bodySnippet ? ` — ${bodySnippet}` : ""}`);
  }
  return JSON.parse(result.body);
}

// ─── Ready to work ────────────────────────────────────────────────────────────
//
// Выводит/убирает ВСЕ анкеты оператора из онлайна на alpha.date, а при начале
// смены ещё и заново запускает сайтовую авторассылку ("Sender") на каждой
// анкете — воспроизводит ручное нажатие "Send" у каждого сохранённого
// сообщения на странице /sender. Всё идёт через WS-туннель — физически
// отправляет запросы расширение AlphaSender Ready (с открытой вкладкой
// alpha.date), а не этот сервер.

async function fetchOperatorProfiles(userId, alphaToken) {
  const profiles = await smartFetch(
    "/api/operator/profiles",
    { method: "GET", timeoutMs: 20_000, tunnelWaitMs: 8_000 },
    alphaToken,
    userId,
  );
  return Array.isArray(profiles) ? profiles : [];
}

// Список анкет оператора — нужен попапу для выбора анкеты на вкладке
// "Инвайты" (у каждой анкеты свои собственные инвайты рассылки).
app.post("/operator/profiles", authenticate, async (req, res) => {
  const { alphaToken } = req.body || {};
  if (!alphaToken) return res.status(400).json({ error: "alphaToken обязателен" });

  try {
    const profiles = await fetchOperatorProfiles(req.user.id, alphaToken);
    res.json({ profiles });
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

async function setProfilesOnlineByIds(userId, alphaToken, externalIds, online) {
  await smartFetch(
    "/api/operator/setProfilesOnlineByIds",
    {
      method: "POST",
      body: JSON.stringify({ externalIds, online: online ? 1 : 0 }),
      timeoutMs: 20_000,
      tunnelWaitMs: 8_000,
    },
    alphaToken,
    userId,
  );
}

// agency_id нужен /api/sender/create, но его нет ни в /api/operator/profiles,
// ни в ответе /api/sender/inviteList — есть только в самом alpha.date JWT.
function decodeAlphaJwtPayload(token) {
  try {
    const part = String(token).split(".")[1];
    const base64 = part.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(Buffer.from(base64, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

// /api/sender/create принимает ТОЛЬКО multipart/form-data (так шлёт сам
// сайт) — обычный JSON-body здесь не воспроизводит поведение формы, поэтому
// собираем тело руками, а не через смартфетчевский "Content-Type: json".
function buildMultipartBody(fields) {
  const boundary = "----AlphaSenderBoundary" + crypto.randomBytes(16).toString("hex");
  const parts = Object.entries(fields).map(
    ([name, value]) => `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
  );
  parts.push(`--${boundary}--\r\n`);
  return { body: parts.join(""), contentType: `multipart/form-data; boundary=${boundary}` };
}

// У сайта на /sender два независимых раздела — "Chat" (короткие
// автосообщения в чат) и "Letter" (письма на 300+ символов, свои шаблоны).
// Оба активируются одним и тем же /api/sender/create, но по-разному
// закодированы — так их шлёт сам сайт двумя разными формами редактора:
//   - Chat:   multipart/form-data, sender_type "Chat"
//   - Letter: обычный JSON, sender_type "Letter", + attachments_content: []
//     (письма поддерживают вложения, даже если список пуст)
// sender_type в запросе — это КОНСТАНТА канала (Chat/Letter с большой
// буквы), а НЕ поле sender_type самого шаблона из inviteList (там оно
// приходит в нижнем регистре, "chat"/"letter").
const SENDER_CHANNELS = [
  { name: "chat", mailType: "Chat", senderType: "Chat", encoding: "multipart" },
  { name: "letter", mailType: "Letter", senderType: "Letter", encoding: "json" },
];

async function fetchSenderMessages(userId, alphaToken, externalId, channel) {
  const messages = await smartFetch(
    `/api/sender/inviteList?external_id=${externalId}&mail_type=${channel.mailType}`,
    { method: "GET", timeoutMs: 20_000, tunnelWaitMs: 8_000, referer: "https://alpha.date/sender" },
    alphaToken,
    userId,
  );
  return Array.isArray(messages) ? messages : [];
}

async function sendMessageToSenderQueue(userId, alphaToken, jwtPayload, msg, channel) {
  const fields = {
    operator_id: msg.operator_id,
    bearer: alphaToken,
    agency_id: jwtPayload?.agency_id ?? "",
    woman_id: msg.profile_id,
    woman_external_id: msg.profile_external_id,
    sender_type: channel.senderType,
    message_type: msg.message_type,
    message_content: msg.message_content,
    audience: "online",
    invite_id: msg.id,
  };

  const options =
    channel.encoding === "json"
      ? {
          method: "POST",
          body: JSON.stringify({ ...fields, exclude_audience: null, attachments_content: [] }),
          timeoutMs: 20_000,
          tunnelWaitMs: 8_000,
          referer: "https://alpha.date/sender",
        }
      : (() => {
          const { body, contentType } = buildMultipartBody({ ...fields, exclude_audience: "null" });
          return { method: "POST", body, contentType, timeoutMs: 20_000, tunnelWaitMs: 8_000, referer: "https://alpha.date/sender" };
        })();

  await smartFetch("/api/sender/create", options, alphaToken, userId);
}

// Одна анкета: для КАЖДОГО канала (Chat и Letter) читает его шаблоны
// рассылки (GET /api/sender/inviteList) и для каждого шаблона, прошедшего
// filterFn, создаёт новую запись в очереди отправки — ровно то, что делает
// клик по "Send" у карточки сообщения на /sender. filterFn позволяет
// переиспользовать этот же код и для "включить всё" (начало смены), и для
// "включить только отключившееся" (фоновая проверка раз в 5 минут, см. ниже).
// Канал обрабатывается независимо от другого — если Letter упал (например,
// у анкеты вообще нет писем), Chat всё равно продолжит обрабатываться.
async function activateSenderMessagesForProfile(userId, alphaToken, jwtPayload, externalId, filterFn) {
  let sent = 0;
  for (const channel of SENDER_CHANNELS) {
    try {
      const messages = await fetchSenderMessages(userId, alphaToken, externalId, channel);
      const targets = messages.filter(filterFn);
      for (const msg of targets) {
        await sendMessageToSenderQueue(userId, alphaToken, jwtPayload, msg, channel);
        sent++;
        // Анти-бот пауза — не бьём по сайту мгновенной пачкой запросов подряд.
        await sleep(350 + Math.random() * 250);
      }
    } catch (err) {
      tunnelLog(ANSI.yellow, `Sender[${channel.name}]: анкета ${externalId} — рассылка не активирована: ${err.message}`);
    }
  }
  return sent;
}

// Все анкеты оператора разом. Ошибка на одной анкете не должна останавливать
// остальные — логируем и продолжаем.
async function activateAllSenderMessages(userId, alphaToken, externalIds, filterFn = () => true) {
  const jwtPayload = decodeAlphaJwtPayload(alphaToken);
  let total = 0;
  for (const externalId of externalIds) {
    try {
      total += await activateSenderMessagesForProfile(userId, alphaToken, jwtPayload, externalId, filterFn);
    } catch (err) {
      tunnelLog(ANSI.yellow, `Sender: анкета ${externalId} — рассылка не активирована: ${err.message}`);
    }
    await sleep(250);
  }
  return total;
}

// userId -> { status: "running"|"done"|"error", ready, startedAt, finishedAt,
// onlineCount, sentCount, error }. Отдельно от readyStatus — тот факт
// "оператор нажал кнопку" сохраняется мгновенно, а вот сама работа на
// alpha.date (вывести анкеты в онлайн + перезапустить Sender) может идти
// десятки секунд и отслеживается здесь, чтобы popup мог спросить "как там
// дела" короткими запросами вместо одного долгого.
const activationProgress = new Map();

// Делает фактическую работу (онлайн + Sender) АСИНХРОННО, не блокируя ответ
// POST /ready — всплывающее окно Chrome-расширения уничтожается при потере
// фокуса вместе со всеми незавершёнными fetch, так что держать HTTP-ответ
// открытым все эти десятки секунд означало бы почти гарантированно потерять
// результат, стоит оператору кликнуть куда-то ещё. Вместо этого отвечаем
// сразу, а прогресс кладём сюда — popup.js опрашивает его через GET /ready.
async function runShiftActivation(userId, alphaToken, ready, startedAt) {
  try {
    const profiles = await fetchOperatorProfiles(userId, alphaToken);
    const externalIds = profiles.map((p) => p.external_id).filter(Boolean);
    if (!externalIds.length) {
      throw new Error("Не найдено анкет оператора (/api/operator/profiles пуст)");
    }

    await setProfilesOnlineByIds(userId, alphaToken, externalIds, ready);

    // Авторассылку ("Sender") перезапускаем только при НАЧАЛЕ смены — у
    // сайта нет симметричного "остановить рассылку" действия в этом месте.
    let sentCount = 0;
    if (ready) {
      sentCount = await activateAllSenderMessages(userId, alphaToken, externalIds);
    }

    activationProgress.set(userId, {
      status: "done",
      ready,
      startedAt,
      finishedAt: new Date().toISOString(),
      onlineCount: externalIds.length,
      sentCount,
      error: null,
    });
    tunnelLog(
      ANSI.cyan,
      `Ready-to-work: ${usernameOf(userId)} — анкет ${ready ? "в онлайне" : "снято с онлайна"}: ${externalIds.length}` +
        (ready ? `, сообщений запущено в рассылку: ${sentCount}` : ""),
    );
  } catch (err) {
    activationProgress.set(userId, {
      status: "error",
      ready,
      startedAt,
      finishedAt: new Date().toISOString(),
      onlineCount: 0,
      sentCount: 0,
      error: err.message,
    });
    tunnelLog(ANSI.red, `Ready-to-work: ошибка у ${usernameOf(userId)}: ${err.message}`);
  }
}

app.post("/ready", authenticate, (req, res) => {
  const { ready, alphaToken } = req.body || {};
  if (typeof ready !== "boolean") {
    return res.status(400).json({ error: "Укажите ready (true/false)" });
  }

  const updatedAt = new Date().toISOString();
  // alphaToken остаётся в памяти только пока ready:true — нужен фоновой
  // проверке ниже; стирается сразу при завершении смены.
  readyStatus.set(req.user.id, { ready, updatedAt, alphaToken: ready ? alphaToken || null : null });

  if (!alphaToken) {
    activationProgress.set(req.user.id, {
      status: "error",
      ready,
      startedAt: updatedAt,
      finishedAt: updatedAt,
      onlineCount: 0,
      sentCount: 0,
      error: "Откройте alpha.date в браузере — без этого анкеты не переключатся.",
    });
  } else {
    activationProgress.set(req.user.id, {
      status: "running",
      ready,
      startedAt: updatedAt,
      finishedAt: null,
      onlineCount: 0,
      sentCount: 0,
      error: null,
    });
    runShiftActivation(req.user.id, alphaToken, ready, updatedAt);
  }

  res.json({ ok: true, ready, updatedAt });
});

app.get("/ready", authenticate, (req, res) => {
  res.json({
    ...getReadyStatus(req.user.id),
    activation: activationProgress.get(req.user.id) || null,
  });
});

// ─── Инвайты рассылки (добавление НОВЫХ шаблонов Chat/Letter) ──────────────────
//
// Отдельно от активации существующих шаблонов выше (которая читает уже
// заведённые инвайты через /api/sender/inviteList и дожимает их через
// /api/sender/create) — здесь оператор заводит СОВСЕМ НОВЫЕ инвайты текстом,
// по одному на строку, для конкретной анкеты, отдельно в Chat и в Letters.
// Эндпоинт создания — /api/sender/addInvite, обычный JSON (не multipart, как
// у create), и sender_type здесь в НИЖНЕМ регистре ("chat"/"letter") — в
// отличие от /api/sender/create, где нужна капитализированная констант канала.
//
// У Chat и Letter РАЗНАЯ форма поля message_content:
//   - chat:   обычная строка — message_content: "текст"
//   - letter: вложенный объект с тем же именем внутри —
//             message_content: { attachments: [], message_content: "текст" }
//             (письма поддерживают вложения; так шлёт сам сайт, даже когда
//             вложений нет — attachments всегда пустой массив).
function buildAddInviteContent(channel, text) {
  return channel === "letter" ? { attachments: [], message_content: text } : text;
}

async function addSingleInvite(userId, alphaToken, { externalId, womanId, text, channel }) {
  await smartFetch(
    "/api/sender/addInvite",
    {
      method: "POST",
      body: JSON.stringify({
        external_id: externalId,
        woman_id: womanId,
        message_content: buildAddInviteContent(channel, text),
        message_type: "SENT_TEXT",
        sender_type: channel, // "chat" | "letter"
      }),
      timeoutMs: 20_000,
      tunnelWaitMs: 8_000,
      referer: "https://alpha.date/sender",
    },
    alphaToken,
    userId,
  );
}

// `${userId}:${channel}` -> { status: "running"|"done"|"error", profileId,
// total, added, errors, error, startedAt, finishedAt }. Так же, как
// activationProgress у "Ready to work" — POST ниже отвечает мгновенно и
// работает в фоне, а не держит HTTP-соединение открытым весь цикл добавления
// (popup Chrome-расширения уничтожается при потере фокуса вместе со всеми
// незавершёнными fetch, так что долгий ответ почти гарантированно потерялся
// бы, стоит оператору закрыть попап на середине). Ключ — пара userId+channel
// (не просто userId), потому что Chat и Letters — два независимых окна с
// двумя независимыми кнопками, которые можно запустить одно за другим не
// дожидаясь друг друга.
const invitesProgress = new Map();

function invitesProgressKey(userId, channel) {
  return `${userId}:${channel}`;
}

async function runAddInvites(userId, channel, profileId, alphaToken, texts) {
  const entry = invitesProgress.get(invitesProgressKey(userId, channel));

  try {
    // addInvite просит woman_id — внутренний id анкеты, которого нет в
    // ответе /operator/profiles под видом external_id, поэтому ищем профиль
    // по external_id среди анкет оператора и берём его собственный id.
    const profiles = await fetchOperatorProfiles(userId, alphaToken);
    const profile = profiles.find((p) => String(p.external_id) === String(profileId));
    if (!profile) throw new Error("Анкета не найдена среди анкет оператора.");
    if (!profile.id) throw new Error("У анкеты нет внутреннего id в ответе alpha.date (woman_id).");

    const errors = [];
    for (const text of texts) {
      try {
        await addSingleInvite(userId, alphaToken, {
          externalId: Number(profileId) || profileId,
          womanId: profile.id,
          text,
          channel,
        });
        entry.added++;
      } catch (err) {
        errors.push(err.message);
      }
      // Анти-бот пауза — та же логика, что при активации Sender-сообщений.
      await sleep(350 + Math.random() * 250);
    }

    entry.status = "done";
    entry.finishedAt = new Date().toISOString();
    entry.errors = errors.slice(0, 3);
    tunnelLog(
      ANSI.cyan,
      `Invites[${channel}]: ${usernameOf(userId)} — анкета ${profileId}: добавлено ${entry.added}/${entry.total}`,
    );
  } catch (err) {
    entry.status = "error";
    entry.finishedAt = new Date().toISOString();
    entry.error = err.message;
    tunnelLog(ANSI.red, `Invites[${channel}]: ошибка у ${usernameOf(userId)}: ${err.message}`);
  }
}

app.post("/invites/add", authenticate, (req, res) => {
  const { profileId, channel, alphaToken, texts } = req.body || {};
  if (!profileId) return res.status(400).json({ error: "Укажите анкету (profileId)" });
  if (!["chat", "letter"].includes(channel))
    return res.status(400).json({ error: "channel должен быть 'chat' или 'letter'" });
  if (!alphaToken) return res.status(400).json({ error: "alphaToken обязателен" });
  if (!Array.isArray(texts) || !texts.length)
    return res.status(400).json({ error: "Укажите хотя бы один текст инвайта" });

  invitesProgress.set(invitesProgressKey(req.user.id, channel), {
    status: "running",
    profileId,
    total: texts.length,
    added: 0,
    errors: [],
    error: null,
    startedAt: new Date().toISOString(),
    finishedAt: null,
  });

  runAddInvites(req.user.id, channel, profileId, alphaToken, texts);

  res.json({ ok: true });
});

app.get("/invites/add/status", authenticate, (req, res) => {
  const channel = req.query.channel;
  if (!["chat", "letter"].includes(channel)) {
    return res.status(400).json({ error: "Укажите channel ('chat' или 'letter')" });
  }
  res.json({ activity: invitesProgress.get(invitesProgressKey(req.user.id, channel)) || null });
});

// ─── Sender watch (раз в 5 минут) ──────────────────────────────────────────────
//
// Сайтовая авторассылка иногда сама отключает сообщения (причина неизвестна,
// это наблюдение заказчика, не задокументированное поведение alpha.date) —
// проверяем каждого оператора "на смене" и заново шлём то, что отключилось.
// "Отключено" = поле status у шаблона в /api/sender/inviteList не равно 1.
const SENDER_WATCH_INTERVAL_MS = Number(process.env.SENDER_WATCH_INTERVAL_MS) || 5 * 60 * 1000;

function isSenderMessageDisabled(msg) {
  return Number(msg.status) !== 1;
}

async function senderWatchTick() {
  for (const [userId, entry] of readyStatus) {
    if (!entry.ready || !entry.alphaToken) continue;

    try {
      const profiles = await fetchOperatorProfiles(userId, entry.alphaToken);
      const externalIds = profiles.map((p) => p.external_id).filter(Boolean);
      if (!externalIds.length) continue;

      const revived = await activateAllSenderMessages(userId, entry.alphaToken, externalIds, isSenderMessageDisabled);
      if (revived > 0) {
        tunnelLog(ANSI.cyan, `Sender-watch: ${usernameOf(userId)} — переотправлено отключившихся сообщений: ${revived}`);
      }
    } catch (err) {
      tunnelLog(ANSI.yellow, `Sender-watch: ошибка у ${usernameOf(userId)}: ${err.message}`);
    }
  }
}

setInterval(() => {
  senderWatchTick().catch((err) => tunnelLog(ANSI.red, `Sender-watch: необработанная ошибка: ${err.message}`));
}, SENDER_WATCH_INTERVAL_MS);

// ─── Start ────────────────────────────────────────────────────────────────────

ensureAdmin().then(() => {
  const httpServer = http.createServer(app);

  const wss = new WebSocketServer({ server: httpServer, path: "/tunnel" });
  wss.on("connection", (ws, req) => {
    // Аутентифицируем расширение по AlphaSender Ready JWT-токену
    const urlParams = new URLSearchParams(req.url.split("?")[1] || "");
    const token = urlParams.get("token");
    const extVersion = urlParams.get("extVersion");

    if (!extVersionOk(extVersion)) {
      ws.close(4003, "Extension version outdated");
      return;
    }

    let userId = null;
    if (token) {
      try {
        const payload = jwt.verify(token, JWT_SECRET);
        const users = readUsers();
        const user = users.find((u) => u.id === payload.id);
        if (user && user.sessionToken === payload.sessionToken) {
          userId = user.id;
        }
      } catch {}
    }

    if (!userId) {
      ws.close(4002, "Unauthorized");
      return;
    }

    ws.userId = userId;
    ws.isAlive = true;
    ws.zombieKilled = false;
    ws.on("pong", () => {
      ws.isAlive = true;
    });

    if (!tunnelClients.has(userId)) tunnelClients.set(userId, new Set());
    tunnelClients.get(userId).add(ws);
    onTunnelClientConnected(userId);
    tunnelLog(ANSI.cyan, `${usernameOf(userId)} (${userId}) подключён (окон: ${tunnelClients.get(userId).size})`);

    ws.on("message", (data) => {
      let msg;
      try {
        msg = JSON.parse(data);
      } catch {
        return;
      }

      const pending = tunnelPending.get(msg.id);
      if (!pending) return;
      clearTimeout(pending.timer);
      tunnelPending.delete(msg.id);
      if (msg.ok) {
        pending.resolve({ status: msg.status, body: msg.body });
      } else {
        pending.reject(new Error(msg.error || "tunnel error"));
      }
    });

    ws.on("close", (code, reason) => {
      const userSet = tunnelClients.get(userId);
      if (userSet) {
        userSet.delete(ws);
        if (userSet.size === 0) tunnelClients.delete(userId);
      }
      const color = ws.zombieKilled ? ANSI.red : ANSI.gray;
      const reasonText = closeReasonText(ws, code, reason);
      tunnelLog(color, `${usernameOf(userId)} (${userId}) отключён — ${reasonText}`);
      failPendingForSocket(ws, reasonText);
    });
  });

  // Раз в 30с пингуем все WS-туннели и закрываем "зомби"-соединения — те,
  // что числятся открытыми, но не ответили pong'ом на предыдущий цикл.
  const tunnelHeartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (ws.isAlive === false) {
        ws.zombieKilled = true;
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30_000);
  wss.on("close", () => clearInterval(tunnelHeartbeat));

  httpServer.listen(PORT, () => {
    console.log(`\nAlphaSender Ready Server → http://localhost:${PORT}`);
    console.log("Дефолтный логин: admin / admin123\n");
  });

  httpServer.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.error(`\n⛔ Порт ${PORT} уже занят. Другой экземпляр сервера уже запущен.`);
      console.error(`   Завершите его (или другой процесс на порту ${PORT}) и запустите снова.\n`);
    } else {
      console.error("Ошибка сервера:", err.message);
    }
    process.exit(1);
  });
});
