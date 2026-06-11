/* ═══════════════════════════════════════════════════════════════════════════════
 *
 *   whispr-esp32 — temporary, end-to-end encrypted chat served by an ESP32.
 *   A bare-bones single-sketch port of the whispr web app (Arduino C++, no
 *   external libraries — just the ESP32 core's WiFi.h + WebServer.h).
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  README / ABOUT
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  The ESP32 is the web server AND the message relay. All encryption still
 *  happens in the visitor's browser with the Web Crypto API, exactly like the
 *  full app — the ESP32 only ever stores opaque AES-GCM ciphertext blobs.
 *
 *  KEPT (byte-compatible with the original whispr crypto):
 *    • PIN chats: PBKDF2(pin, salt 'whispr-salt-v1', 100,000 iter, SHA-256)
 *      → AES-GCM-256. Room ID = base64url(first 12 bytes of
 *      SHA-256('whispr-pin-v1:' + pin)). The PIN lives in the URL #hash only —
 *      browsers never send the hash to the server.
 *    • "create chat link" (random 14-char PIN + share URL) and "join with pin"
 *    • Optional room passwords (SHA-256, checked client-side)
 *    • Default name IDs (Nebula, Kraken, Cipher, ... derived from sender tag
 *      + room id — same name tables as the original)
 *    • The same dark monospace UI, message bubbles, timestamps, 1.5 s polling
 *    • Deletion timers: messages wipe 48 h after last activity, rooms expire
 *      after 90 days (adjustable below)
 *
 *  REMOVED (bare bones — this is a microcontroller):
 *    • file/image transfer, custom display names, bubble colors
 *    • legacy ECDH 2-party rooms, private side-chats
 *    • PWA install / service worker / icons / chat-list page
 *    • Redis — rooms live in RAM (a power cycle wipes everything)
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  INSTALL
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  Hardware: any regular ESP32 dev board (WROOM-32 etc., ~520 KB RAM).
 *
 *  Arduino IDE:
 *    1. File → Preferences → Additional boards manager URLs, add:
 *       https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json
 *    2. Tools → Board → Boards Manager → install "esp32" (by Espressif)
 *    3. Select your board (e.g. "ESP32 Dev Module")
 *    4. Set WIFI_SSID / WIFI_PASS below
 *    5. Upload. The Serial Monitor (115200 baud) prints the URL when ready.
 *
 *  arduino-cli:
 *    arduino-cli core install esp32:esp32
 *    arduino-cli compile --fqbn esp32:esp32:esp32 whispr-esp32
 *    arduino-cli upload  --fqbn esp32:esp32:esp32 -p /dev/ttyUSB0 whispr-esp32
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  !! HTTPS WARNING — READ THIS BEFORE EXPOSING IT TO THE INTERNET !!
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  Browsers only enable the Web Crypto API (crypto.subtle — the thing that
 *  does ALL the encryption here) in a "secure context": an https:// page or
 *  http://localhost. The ESP32 serves plain http://, so:
 *
 *    • On your LAN via http://<esp-ip>/ the page will show a clear error
 *      instead of a broken app (it can't encrypt there).
 *    • To use it for real, put a TLS layer in front of the ESP32 — you said
 *      you'll handle internet security; the usual options are:
 *        - Cloudflare Tunnel:  cloudflared tunnel --url http://<esp-ip>:80
 *        - nginx/Caddy reverse proxy with a certificate, proxying to the ESP32
 *        - quick local testing: ssh -L 8080:<esp-ip>:80 somewhere, then open
 *          http://localhost:8080 (localhost counts as a secure context)
 *
 *  Native TLS on the ESP32 itself was deliberately left out: it needs a lot
 *  of RAM, is slow, and self-signed certs trigger browser warnings anyway.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  CHANGE DELETION TIMES HERE  (and capacity knobs)
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *    MESSAGES_TTL_MS — messages wipe this long after the room's last message.
 *                      default 48 h; one week = 7LL*24*60*60*1000
 *    ROOM_TTL_MS     — rooms expire this long after their last activity.
 *                      default 90 days; one day = 24LL*60*60*1000
 *      (If you change these, also update the two human-readable strings in
 *       the HTML page below — search for "48h" — so the UI text matches.)
 *
 *    MAX_ROOMS / MAX_MSGS_PER_ROOM / MAX_CT_B64 — RAM budget. Worst case heap:
 *      MAX_ROOMS × MAX_MSGS_PER_ROOM × (MAX_CT_B64 + ~40 B overhead)
 *      = 4 × 24 × ~1.1 KB ≈ 105 KB, comfortably inside the ~200 KB the ESP32
 *      has free once WiFi + the web server are running. Raise with care.
 *    When a room's ring buffer is full the oldest message is dropped; when the
 *    room table is full the room idle the longest is evicted.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  ARCHITECTURE NOTES
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *    • Routes:  GET  /                     the single-page UI (from flash)
 *               /?p#pin                    share-link gateway (handled in JS)
 *               /?room=<id>#<pin>          a chat room       (handled in JS)
 *               POST /api/create-room      {pinRoomId, passwordHash?}
 *               GET  /api/room-info        ?roomId=
 *               POST /api/send-message     {roomId, encryptedPayload, iv, senderTag}
 *               GET  /api/get-messages     ?roomId=&since=
 *      Same JSON shapes as the original app, with ONE addition: get-messages
 *      includes "now" (server clock, ms). The ESP32 has no real-time clock,
 *      so timestamps are "ms since boot"; the browser computes
 *      offset = Date.now() - now once and renders correct wall-clock times.
 *    • Time uses esp_timer_get_time() (64-bit µs since boot) — immune to the
 *      ~49.7-day rollover of 32-bit millis().
 *    • JSON parsing is a tiny field scanner; it is safe only because every
 *      accepted value is strictly validated (base64 / base64url / hex), so
 *      quotes and backslashes can never appear inside values. Anything else
 *      is rejected with 400.
 *    • The synchronous WebServer is plenty: each request is a RAM lookup and
 *      a few ms; even a dozen browsers polling every 1.5 s barely queue.
 *
 * ═══════════════════════════════════════════════════════════════════════════════ */

#include <WiFi.h>
#include <WebServer.h>

/* ═══════════════════════ CONFIG ═══════════════════════ */

#define WIFI_SSID "your-wifi-name"
#define WIFI_PASS "your-wifi-password"
#define HTTP_PORT 80

/* ── CHANGE DELETION TIMES HERE ───────────────────────── */
#define MESSAGES_TTL_MS (48LL * 60 * 60 * 1000)      // messages: 48 hours after last activity
#define ROOM_TTL_MS     (90LL * 24 * 60 * 60 * 1000) // rooms: 90 days after last activity
/* ─────────────────────────────────────────────────────── */

#define MAX_ROOMS          4    // concurrent rooms kept in RAM
#define MAX_MSGS_PER_ROOM  24   // ring buffer per room (oldest dropped when full)
#define MAX_CT_B64         1024 // max base64 ciphertext per message (~740 B plaintext)
#define SWEEP_INTERVAL_MS  30000

/* ═══════════════════════ DATA MODEL ═══════════════════════ */

// 64-bit monotonic milliseconds since boot (no 49-day millis() rollover).
static inline int64_t nowMs() { return esp_timer_get_time() / 1000; }

struct Msg {
  uint32_t id;
  int64_t  ts;
  char     tag[9];     // sender tag: up to 8 hex chars
  char     iv[25];     // base64 of the 12-byte AES-GCM IV (16 chars + slack)
  char    *payload;    // malloc'd base64 ciphertext (freed on overwrite/expiry)
};

struct Room {
  bool     used;
  char     id[24];           // base64url room id (16 chars) + NUL
  bool     hasPassword;
  char     passwordHash[65]; // SHA-256 hex + NUL
  int64_t  lastActivity;     // refreshed on every send → room TTL
  int64_t  msgsLastActivity; // refreshed on every send → messages TTL
  uint16_t head, count;      // ring buffer
  Msg      msgs[MAX_MSGS_PER_ROOM];
};

static Room rooms[MAX_ROOMS];
static uint32_t nextMsgId = 1;
static int64_t lastTsIssued = 0;
static WebServer server(HTTP_PORT);

/* ═══════════════════════ ROOM STORE ═══════════════════════ */

static void clearMessages(Room &r) {
  for (uint16_t i = 0; i < MAX_MSGS_PER_ROOM; i++) {
    if (r.msgs[i].payload) { free(r.msgs[i].payload); r.msgs[i].payload = nullptr; }
  }
  r.head = r.count = 0;
}

static void freeRoom(Room &r) {
  clearMessages(r);
  r.used = false;
  r.id[0] = 0;
}

static bool roomExpired(const Room &r)  { return nowMs() - r.lastActivity > ROOM_TTL_MS; }
static bool msgsExpired(const Room &r)  { return nowMs() - r.msgsLastActivity > MESSAGES_TTL_MS; }

// Find a live room by id (lazily expiring it first — like a Redis TTL would).
static Room *findRoom(const String &id) {
  for (int i = 0; i < MAX_ROOMS; i++) {
    if (!rooms[i].used || strcmp(rooms[i].id, id.c_str()) != 0) continue;
    if (roomExpired(rooms[i])) { freeRoom(rooms[i]); return nullptr; }
    if (rooms[i].count && msgsExpired(rooms[i])) clearMessages(rooms[i]); // messages wipe, room stays
    return &rooms[i];
  }
  return nullptr;
}

// Get a free slot; if the table is full, evict the room idle the longest.
static Room *allocRoom() {
  Room *oldest = nullptr;
  for (int i = 0; i < MAX_ROOMS; i++) {
    if (!rooms[i].used) return &rooms[i];
    if (roomExpired(rooms[i])) { freeRoom(rooms[i]); return &rooms[i]; }
    if (!oldest || rooms[i].lastActivity < oldest->lastActivity) oldest = &rooms[i];
  }
  freeRoom(*oldest); // RAM is finite: LRU eviction when all slots are live
  return oldest;
}

// Strictly-increasing timestamps so the client's `since` polling never skips
// two messages that landed in the same millisecond.
static int64_t nextTs() {
  int64_t t = nowMs();
  if (t <= lastTsIssued) t = lastTsIssued + 1;
  lastTsIssued = t;
  return t;
}

static void pushMsg(Room &r, const String &payload, const String &iv, const String &tag) {
  uint16_t idx;
  if (r.count < MAX_MSGS_PER_ROOM) { idx = (r.head + r.count) % MAX_MSGS_PER_ROOM; r.count++; }
  else { idx = r.head; r.head = (r.head + 1) % MAX_MSGS_PER_ROOM; } // ring full: drop oldest
  Msg &m = r.msgs[idx];
  if (m.payload) free(m.payload);
  m.payload = strdup(payload.c_str());
  m.id = nextMsgId++;
  m.ts = nextTs();
  strlcpy(m.tag, tag.c_str(), sizeof(m.tag));
  strlcpy(m.iv, iv.c_str(), sizeof(m.iv));
  int64_t t = nowMs();
  r.lastActivity = t;       // same semantics as the original touchRoom():
  r.msgsLastActivity = t;   // every send refreshes both deletion timers
}

static void sweepExpired() {
  for (int i = 0; i < MAX_ROOMS; i++) {
    if (!rooms[i].used) continue;
    if (roomExpired(rooms[i])) freeRoom(rooms[i]);
    else if (rooms[i].count && msgsExpired(rooms[i])) clearMessages(rooms[i]);
  }
}

/* ═══════════════════════ SMALL HELPERS ═══════════════════════ */

static bool charsetOk(const String &s, const char *extra) {
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (isalnum((unsigned char)c) || strchr(extra, c)) continue;
    return false;
  }
  return true;
}
static bool isB64Url(const String &s) { return s.length() > 0 && charsetOk(s, "-_"); }
static bool isB64(const String &s)    { return s.length() > 0 && charsetOk(s, "+/="); }
static bool isHexLower(const String &s) {
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) continue;
    return false;
  }
  return s.length() > 0;
}

// Extract "key":"value" from a JSON body. Returns false for missing keys and
// for non-string values (null, numbers). ONLY safe together with the strict
// charset validation above — accepted values can never contain '"' or '\'.
static bool jsonField(const String &body, const char *key, String &out) {
  String pat = String("\"") + key + "\"";
  int k = body.indexOf(pat);
  if (k < 0) return false;
  int c = body.indexOf(':', k + pat.length());
  if (c < 0) return false;
  int i = c + 1;
  while (i < (int)body.length() && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n')) i++;
  if (i >= (int)body.length() || body[i] != '"') return false;
  int e = body.indexOf('"', i + 1);
  if (e < 0) return false;
  out = body.substring(i + 1, e);
  return true;
}

static String i64str(int64_t v) {
  char buf[24];
  snprintf(buf, sizeof(buf), "%lld", (long long)v);
  return String(buf);
}

static void sendJson(int code, const String &body) {
  server.send(code, "application/json", body);
}

/* ═══════════════════════ API HANDLERS ═══════════════════════ */
/* Same JSON shapes as the original whispr API (PIN-room subset). */

// POST /api/create-room   {pinRoomId, passwordHash?} → {roomId}
// Creating an existing room is a no-op (the original used Redis SET NX).
static void handleCreateRoom() {
  String body = server.arg("plain");
  if (body.length() > 600) { sendJson(413, F("{\"error\":\"too large\"}")); return; }

  String pinRoomId, passwordHash;
  bool hasPin = jsonField(body, "pinRoomId", pinRoomId);
  bool hasPw  = jsonField(body, "passwordHash", passwordHash);

  if (!hasPin || pinRoomId.length() < 4 || pinRoomId.length() > 22 || !isB64Url(pinRoomId)) {
    sendJson(400, F("{\"error\":\"pin rooms only\"}")); return;
  }
  if (hasPw && (passwordHash.length() != 64 || !isHexLower(passwordHash))) {
    sendJson(400, F("{\"error\":\"bad passwordHash\"}")); return;
  }

  Room *r = findRoom(pinRoomId);
  if (!r) {
    r = allocRoom();
    memset(r, 0, sizeof(Room)); // payload ptrs were freed by freeRoom/allocRoom
    r->used = true;
    strlcpy(r->id, pinRoomId.c_str(), sizeof(r->id));
    r->hasPassword = hasPw;
    if (hasPw) strlcpy(r->passwordHash, passwordHash.c_str(), sizeof(r->passwordHash));
    int64_t t = nowMs();
    r->lastActivity = t;
    r->msgsLastActivity = t;
  }
  sendJson(200, String("{\"roomId\":\"") + pinRoomId + "\"}");
}

// GET /api/room-info?roomId= → {exists, hasPassword, passwordHash, isPinRoom}
static void handleRoomInfo() {
  String roomId = server.arg("roomId");
  if (!roomId.length()) { sendJson(400, F("{\"error\":\"Missing roomId\"}")); return; }
  Room *r = isB64Url(roomId) ? findRoom(roomId) : nullptr;
  if (!r) { sendJson(200, F("{\"exists\":false}")); return; }
  String out = F("{\"exists\":true,\"hasPassword\":");
  out += r->hasPassword ? F("true") : F("false");
  out += F(",\"passwordHash\":");
  out += r->hasPassword ? (String("\"") + r->passwordHash + "\"") : String(F("null"));
  out += F(",\"isPinRoom\":true}");
  sendJson(200, out);
}

// POST /api/send-message  {roomId, encryptedPayload, iv, senderTag} → {ok:true}
static void handleSendMessage() {
  String body = server.arg("plain");
  if (body.length() > MAX_CT_B64 + 400) { sendJson(413, F("{\"error\":\"message too large\"}")); return; }

  String roomId, payload, iv, tag;
  if (!jsonField(body, "roomId", roomId) || !jsonField(body, "encryptedPayload", payload)) {
    sendJson(400, F("{\"error\":\"Missing fields\"}")); return;
  }
  jsonField(body, "iv", iv);
  jsonField(body, "senderTag", tag);

  if (!isB64Url(roomId) || roomId.length() > 22)          { sendJson(400, F("{\"error\":\"bad roomId\"}")); return; }
  if (!isB64(payload) || payload.length() > MAX_CT_B64)   { sendJson(400, F("{\"error\":\"bad payload\"}")); return; }
  if (!isB64(iv) || iv.length() > 24)                     { sendJson(400, F("{\"error\":\"bad iv\"}")); return; }
  if (tag.length() > 8 || !charsetOk(tag, ""))            { sendJson(400, F("{\"error\":\"bad tag\"}")); return; }

  Room *r = findRoom(roomId);
  if (!r) { sendJson(404, F("{\"error\":\"Room not found\"}")); return; }

  pushMsg(*r, payload, iv, tag); // server only ever sees encrypted blobs
  sendJson(200, F("{\"ok\":true}"));
}

// GET /api/get-messages?roomId=&since= → {exists, now, messages:[...]}
// "now" lets the browser map boot-relative timestamps to wall-clock time.
static void handleGetMessages() {
  String roomId = server.arg("roomId");
  int64_t since = strtoll(server.arg("since").c_str(), nullptr, 10);
  if (!roomId.length()) { sendJson(400, F("{\"error\":\"Missing roomId\"}")); return; }

  Room *r = isB64Url(roomId) ? findRoom(roomId) : nullptr;
  if (!r) { sendJson(200, F("{\"exists\":false,\"messages\":[]}")); return; }

  // Pre-size the response so we build it with one allocation.
  size_t need = 96;
  for (uint16_t i = 0; i < r->count; i++) {
    const Msg &m = r->msgs[(r->head + i) % MAX_MSGS_PER_ROOM];
    if (m.ts > since) need += strlen(m.payload) + 120;
  }
  String out;
  out.reserve(need);
  out += F("{\"exists\":true,\"now\":");
  out += i64str(nowMs());
  out += F(",\"messages\":[");
  bool first = true;
  for (uint16_t i = 0; i < r->count; i++) {
    const Msg &m = r->msgs[(r->head + i) % MAX_MSGS_PER_ROOM];
    if (m.ts <= since) continue;
    if (!first) out += ',';
    first = false;
    out += F("{\"id\":\"");
    out += m.id;
    out += F("\",\"encryptedPayload\":\"");
    out += m.payload;
    out += F("\",\"iv\":\"");
    out += m.iv;
    out += F("\",\"senderTag\":\"");
    out += m.tag;
    out += F("\",\"ts\":");
    out += i64str(m.ts);
    out += '}';
  }
  out += F("]}");
  sendJson(200, out);
}

/* ═══════════════════════ THE PAGE (served from flash) ═══════════════════════
 * One HTML page covers home (/), the share-link gateway (/?p#pin) and rooms
 * (/?room=<id>#<pin>) — the view is picked client-side so the PIN never
 * leaves the browser. The crypto functions are transcribed VERBATIM from the
 * original whispr app: that is what keeps the encryption byte-compatible.
 * If you change the TTLs above, update the two "48h"/"90 days" strings here.
 * ═══════════════════════════════════════════════════════════════════════════ */

static const char PAGE[] PROGMEM = R"~~~(<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<title>whispr</title>
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<meta name="theme-color" content="#111111">
<style>
*{box-sizing:border-box}
body{margin:0;padding:0;background:#111;color:#ccc;font-family:monospace;-webkit-text-size-adjust:100%}
.screen{min-height:100dvh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;gap:12px}
.card{display:flex;flex-direction:column;align-items:flex-start;gap:16px;width:100%;max-width:380px}
h1{margin:0;font-size:28px;color:#ddd;font-weight:400;letter-spacing:2px}
.sub{margin:0;font-size:10px;color:#444}
.check{display:flex;align-items:center;font-size:13px;color:#777;cursor:pointer;user-select:none}
.check input{accent-color:#444;margin-right:8px}
.hint{margin:0 0 6px;font-size:11px;color:#555}
.pwrow{display:flex;align-items:center;gap:10px;background:#1e1e1e;border-radius:10px;padding:9px 12px;justify-content:space-between;width:100%}
.pwtext{font-size:13px;color:#aaa;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.wrap{font-size:11px;word-break:break-all;white-space:normal}
.smallbtn{background:none;border:1px solid #333;border-radius:6px;padding:4px 10px;color:#666;font-family:monospace;font-size:11px;cursor:pointer;flex-shrink:0}
.bigbtn{width:100%;background:#1e1e1e;border:none;border-radius:12px;padding:13px 0;color:#999;font-family:monospace;font-size:14px;cursor:pointer;letter-spacing:1px}
.ghost{background:none;border:none;color:#555;cursor:pointer;font-size:13px;font-family:monospace;margin-top:8px;padding:0}
.divider{width:100%;height:1px;background:#1e1e1e}
.pininput{width:100%;background:#1e1e1e;border:none;border-radius:12px;padding:13px 14px;color:#ccc;font-family:monospace;font-size:14px;outline:none;letter-spacing:1px}
.input{background:#1e1e1e;border:none;border-radius:10px;padding:10px 14px;color:#ccc;font-family:monospace;font-size:14px;outline:none;width:100%}
.btn{background:#1e1e1e;border:none;border-radius:10px;padding:10px 14px;color:#888;font-family:monospace;font-size:13px;cursor:pointer;width:100%}
.err{font-size:11px;color:#f66;margin:0}
.dim{color:#666;font-size:13px}
.footer{position:fixed;bottom:16px;left:0;right:0;text-align:center;font-size:10px;color:#333}
.chat{display:flex;flex-direction:column;height:100dvh}
.msgs{flex:1;overflow-y:auto;padding:20px 16px 8px;display:flex;flex-direction:column}
.mrow{display:flex;margin-bottom:6px;width:100%}
.bubble{padding:8px 12px;border-radius:14px;word-break:break-word;max-width:72%}
.label{font-size:11px;color:rgba(255,255,255,0.35);margin-bottom:4px}
.mtext{font-size:14px;line-height:1.5;white-space:pre-wrap;word-break:break-word}
.mtime{font-size:10px;opacity:0.35;display:block;margin-top:4px}
.bar{display:flex;align-items:flex-end;gap:8px;padding:10px 12px 18px;background:#111;border-top:1px solid #1e1e1e}
.bar textarea{flex:1;background:#1e1e1e;border:none;border-radius:12px;padding:10px 14px;color:#ccc;font-family:monospace;font-size:14px;resize:none;outline:none;line-height:1.5;max-height:120px;overflow-y:auto}
.iconbtn{background:none;border:none;color:#555;cursor:pointer;font-size:20px;padding:6px;line-height:1;flex-shrink:0}
.gap10{display:flex;flex-direction:column;gap:10px;width:100%;max-width:340px}
.center60{text-align:center;margin-top:60px}
</style></head><body><div id="root"></div>
<script>
'use strict';
var root = document.getElementById('root');

// Tiny DOM helper
function el(tag, cls, text) {
  var e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// E2EE needs a secure context (https:// or http://localhost). The ESP32 serves
// plain http, so TLS must come from a proxy/tunnel in front — see the sketch README.
if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
  var s = el('div', 'screen');
  s.appendChild(el('span', 'dim', 'this page needs HTTPS for in-browser encryption.'));
  var d2 = el('span', 'dim', 'put the ESP32 behind a TLS reverse proxy or a Cloudflare Tunnel,');
  var d3 = el('span', 'dim', 'or open it through a localhost port-forward.');
  d2.style.fontSize = '11px'; d3.style.fontSize = '11px';
  s.appendChild(d2); s.appendChild(d3);
  root.appendChild(s);
} else {
  main();
}

function main() {

// ── Default name IDs (ported from the original lib/names.js) ──
var THEMES = {
  cosmic:    ['Nebula', 'Quasar', 'Pulsar', 'Comet', 'Eclipse', 'Zenith', 'Aether', 'Void', 'Flux', 'Nova', 'Orbit', 'Meteor'],
  cryptid:   ['Wraith', 'Specter', 'Phantom', 'Shade', 'Banshee', 'Revenant', 'Apparition', 'Poltergeist', 'Umbra'],
  'deep-sea': ['Abyssal', 'Kraken', 'Leviathan', 'Nautilus', 'Triton', 'Pelagic', 'Bathyal', 'Hadal', 'Benthic'],
  glitch:    ['Cipher', 'Daemon', 'Vector', 'Kernel', 'Null', 'Hex', 'Packet', 'Buffer', 'Stack', 'Pragma', 'Sigil'],
};
function simpleHash(str) { return str.split('').reduce(function (a, c) { return a + c.charCodeAt(0) }, 0) }
function deriveTheme(roomId) { var k = Object.keys(THEMES); return k[simpleHash(roomId) % k.length] }
function deriveName(tag, roomId) { var t = THEMES[deriveTheme(roomId)]; return t[simpleHash(tag + roomId) % t.length] }

// ── Crypto (verbatim from the original whispr — byte-compatible) ──
async function derivePinKey(pin) {
  var enc = new TextEncoder();
  var km = await crypto.subtle.importKey('raw', enc.encode(pin), { name: 'PBKDF2' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('whispr-salt-v1'), iterations: 100000, hash: 'SHA-256' },
    km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function pinToRoomId(pin) {
  var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('whispr-pin-v1:' + pin));
  return btoa(String.fromCharCode.apply(null, Array.from(new Uint8Array(buf).slice(0, 12))))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
async function encryptText(key, text) {
  var iv = crypto.getRandomValues(new Uint8Array(12));
  var cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(text));
  return {
    encryptedPayload: btoa(String.fromCharCode.apply(null, Array.from(new Uint8Array(cipher)))),
    iv: btoa(String.fromCharCode.apply(null, Array.from(iv))),
  };
}
async function decryptText(key, dataB64, ivB64) {
  try {
    var iv = Uint8Array.from(atob(ivB64), function (c) { return c.charCodeAt(0) });
    var data = Uint8Array.from(atob(dataB64), function (c) { return c.charCodeAt(0) });
    var plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, data);
    return new TextDecoder().decode(plain);
  } catch (e) { return '[decryption failed]' }
}
async function hashPassword(pw) {
  var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pw));
  return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, '0') }).join('');
}
function generatePassword(len) {
  var chars = 'abcdefghijkmnpqrstuvwxyz23456789';
  return Array.from(crypto.getRandomValues(new Uint8Array(len || 8)))
    .map(function (b) { return chars[b % chars.length] }).join('');
}
function generateLinkPin(len) {
  var chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  return Array.from(crypto.getRandomValues(new Uint8Array(len || 14)))
    .map(function (b) { return chars[b % chars.length] }).join('');
}
function postJson(url, body) {
  return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

// ── Routing: /?p#pin (gateway) | /?room=id#pin | / (home) ──
var q = new URLSearchParams(location.search);
if (q.has('p')) gateway();
else if (q.get('room')) roomView(q.get('room'));
else homeView();

// ── Gateway: share links land here with the PIN in the #hash ──
function gateway() {
  var scr = el('div', 'screen');
  scr.appendChild(el('span', 'dim', 'joining...'));
  root.appendChild(scr);
  var pin = location.hash.slice(1).trim();
  if (!pin) { location.replace('/'); return }
  (async function () {
    var roomId = await pinToRoomId(pin);
    sessionStorage.setItem('whispr:' + roomId + ':pin', pin);
    await postJson('/api/create-room', { pinRoomId: roomId });
    location.replace('/?room=' + encodeURIComponent(roomId) + '#' + pin);
  })().catch(function () { scr.textContent = 'something went wrong' });
}

// ── Home: create chat link (optional password) / join with pin ──
function homeView() {
  var usePassword = false, password = '', creating = false, created = null;

  function render() {
    root.innerHTML = '';
    var scr = el('div', 'screen');
    var card = el('div', 'card');

    var head = el('div'); head.style.width = '100%';
    head.appendChild(el('h1', null, 'whispr'));
    head.appendChild(el('p', 'sub', 'messages wipe in 48h · rooms last 90 days · end-to-end encrypted · no logs'));
    card.appendChild(head);

    if (!created) {
      var label = el('label', 'check');
      var cb = el('input'); cb.type = 'checkbox'; cb.checked = usePassword;
      cb.onchange = function () {
        usePassword = cb.checked;
        if (usePassword && !password) password = generatePassword();
        render();
      };
      label.appendChild(cb);
      label.appendChild(document.createTextNode('password protect this chat'));
      card.appendChild(label);

      if (usePassword) {
        var pwwrap = el('div'); pwwrap.style.width = '100%';
        pwwrap.appendChild(el('p', 'hint', 'share this password separately, before the link.'));
        pwwrap.appendChild(pwRow(password, false));
        card.appendChild(pwwrap);
      }

      var createBtn = el('button', 'bigbtn', creating ? 'creating...' : 'create chat link');
      createBtn.disabled = creating;
      createBtn.onclick = async function () {
        creating = true; render();
        var linkPin = generateLinkPin();
        var roomId = await pinToRoomId(linkPin);
        var passwordHash = (usePassword && password) ? await hashPassword(password) : null;
        await postJson('/api/create-room', { pinRoomId: roomId, passwordHash: passwordHash });
        created = { shareUrl: location.origin + '/?p#' + linkPin, password: usePassword ? password : null, roomId: roomId, linkPin: linkPin };
        creating = false; render();
      };
      card.appendChild(createBtn);
    } else {
      if (created.password) {
        var pd = el('div'); pd.style.width = '100%';
        pd.appendChild(el('p', 'hint', 'password'));
        pd.appendChild(pwRow(created.password, false));
        card.appendChild(pd);
      }
      var sd = el('div'); sd.style.width = '100%';
      sd.appendChild(el('p', 'hint', 'share link · anyone with this opens the chat'));
      sd.appendChild(pwRow(created.shareUrl, true));
      card.appendChild(sd);

      var openBtn = el('button', 'bigbtn', 'open chat →');
      openBtn.onclick = function () {
        sessionStorage.setItem('whispr:' + created.roomId + ':pin', created.linkPin);
        location.href = '/?room=' + encodeURIComponent(created.roomId) + '#' + created.linkPin;
      };
      card.appendChild(openBtn);
      var again = el('button', 'ghost', 'create another');
      again.onclick = function () { created = null; password = ''; usePassword = false; render() };
      card.appendChild(again);
    }

    card.appendChild(el('div', 'divider'));

    var pinInput = el('input', 'pininput');
    pinInput.type = 'text'; pinInput.placeholder = 'create/join chat with pin';
    pinInput.maxLength = 20; pinInput.autocomplete = 'off'; pinInput.spellcheck = false;
    var pinErr = el('p', 'err', ''); pinErr.style.display = 'none';
    var joinBtn = el('button', 'bigbtn', 'join with pin →');
    joinBtn.style.opacity = 0.4; joinBtn.disabled = true;
    function showErr(m) { pinErr.textContent = m; pinErr.style.display = m ? '' : 'none' }
    pinInput.oninput = function () {
      showErr('');
      joinBtn.disabled = pinInput.value.length < 4;
      joinBtn.style.opacity = pinInput.value.length < 4 ? 0.4 : 1;
    };
    pinInput.onkeydown = function (e) { if (e.key === 'Enter') join() };
    async function join() {
      var trimmed = pinInput.value.trim();
      if (trimmed.length < 4) { showErr('min 4 characters'); return }
      if (!/^[a-zA-Z0-9]+$/.test(trimmed)) { showErr('letters and numbers only'); return }
      joinBtn.textContent = 'joining...'; joinBtn.disabled = true;
      var roomId = await pinToRoomId(trimmed);
      sessionStorage.setItem('whispr:' + roomId + ':pin', trimmed);
      await postJson('/api/create-room', { pinRoomId: roomId });
      location.href = '/?room=' + encodeURIComponent(roomId);
    }
    joinBtn.onclick = join;
    card.appendChild(pinInput); card.appendChild(pinErr); card.appendChild(joinBtn);

    scr.appendChild(card);
    var foot = el('p', 'footer', 'messages are encrypted in your browser · the server never sees them');
    root.appendChild(scr);
    root.appendChild(foot);
  }

  function pwRow(text, wrap) {
    var row = el('div', 'pwrow');
    var span = el('span', 'pwtext' + (wrap ? ' wrap' : ''), text);
    var btn = el('button', 'smallbtn', 'copy');
    btn.onclick = function () {
      navigator.clipboard.writeText(text).catch(function () {});
      btn.textContent = 'copied';
      setTimeout(function () { btn.textContent = 'copy' }, 1800);
    };
    row.appendChild(span); row.appendChild(btn);
    return row;
  }

  render();
}

// ── Room view: pin gate, password gate, chat ──
function roomView(roomId) {
  var sharedKey = null, myTag = null, lastSeen = 0, tsOffset = null;
  var messages = [], cache = {};
  var msgsEl = null, bottomEl = null, textEl = null;

  screenMsg('connecting...');

  async function init(skipPasswordCheck) {
    var hashPin = location.hash.slice(1);
    if (hashPin && !sessionStorage.getItem('whispr:' + roomId + ':pin')) {
      sessionStorage.setItem('whispr:' + roomId + ':pin', hashPin);
    }
    var info = await (await fetch('/api/room-info?roomId=' + encodeURIComponent(roomId))).json();
    if (!info.exists) { expired(); return }

    var pin = sessionStorage.getItem('whispr:' + roomId + ':pin');
    if (!pin) { pinGate(''); return }
    if (info.hasPassword && !skipPasswordCheck) { passwordGate(info.passwordHash); return }

    if (await pinToRoomId(pin) !== roomId) {
      sessionStorage.removeItem('whispr:' + roomId + ':pin');
      pinGate('wrong pin');
      return;
    }

    sharedKey = await derivePinKey(pin);
    myTag = sessionStorage.getItem('whispr:' + roomId + ':tag');
    if (!myTag) {
      myTag = Array.from(crypto.getRandomValues(new Uint8Array(4)), function (b) { return b.toString(16).padStart(2, '0') }).join('');
      sessionStorage.setItem('whispr:' + roomId + ':tag', myTag);
    }
    buildChat();
  }

  function screenMsg(text) {
    root.innerHTML = '';
    var scr = el('div', 'screen');
    scr.appendChild(el('span', 'dim', text));
    root.appendChild(scr);
  }

  function expired() {
    root.innerHTML = '';
    var scr = el('div', 'screen');
    scr.appendChild(el('span', 'dim', 'this link has expired or does not exist.'));
    var back = el('button', 'ghost', '← back');
    back.onclick = function () { location.href = '/' };
    scr.appendChild(back);
    root.appendChild(scr);
    sharedKey = null; // stops the poll from doing anything
  }

  function pinGate(err) {
    root.innerHTML = '';
    var scr = el('div', 'screen');
    var box = el('div', 'gap10');
    box.appendChild(el('span', 'dim', 'enter the pin to join this chat.'));
    var input = el('input', 'input');
    input.type = 'text'; input.placeholder = 'enter pin'; input.maxLength = 20;
    input.autocomplete = 'off'; input.spellcheck = false;
    var errEl = el('p', 'err', err || ''); errEl.style.display = err ? '' : 'none';
    var btn = el('button', 'btn', 'join');
    function showErr(m) { errEl.textContent = m; errEl.style.display = m ? '' : 'none' }
    input.oninput = function () { showErr('') };
    input.onkeydown = function (e) { if (e.key === 'Enter') submit() };
    async function submit() {
      var trimmed = input.value.trim();
      if (trimmed.length < 4) { showErr('min 4 characters'); return }
      if (await pinToRoomId(trimmed) !== roomId) { showErr('wrong pin'); return }
      sessionStorage.setItem('whispr:' + roomId + ':pin', trimmed);
      init();
    }
    btn.onclick = submit;
    var back = el('button', 'ghost', '← back');
    back.onclick = function () { location.href = '/' };
    box.appendChild(input); box.appendChild(errEl); box.appendChild(btn); box.appendChild(back);
    scr.appendChild(box);
    root.appendChild(scr);
    input.focus();
  }

  function passwordGate(passwordHash) {
    root.innerHTML = '';
    var scr = el('div', 'screen');
    var box = el('div', 'gap10');
    box.appendChild(el('span', 'dim', 'this chat is password protected.'));
    var input = el('input', 'input');
    input.type = 'password'; input.placeholder = 'enter password';
    var errEl = el('p', 'err', ''); errEl.style.display = 'none';
    var btn = el('button', 'btn', 'enter');
    async function submit() {
      if (await hashPassword(input.value) !== passwordHash) {
        errEl.textContent = 'wrong password'; errEl.style.display = '';
        return;
      }
      init(true);
    }
    input.onkeydown = function (e) { if (e.key === 'Enter') submit() };
    btn.onclick = submit;
    var back = el('button', 'ghost', '← back');
    back.onclick = function () { location.href = '/' };
    box.appendChild(input); box.appendChild(errEl); box.appendChild(btn); box.appendChild(back);
    scr.appendChild(box);
    root.appendChild(scr);
    input.focus();
  }

  function buildChat() {
    root.innerHTML = '';
    var chat = el('div', 'chat');
    msgsEl = el('div', 'msgs');
    bottomEl = el('div');
    chat.appendChild(msgsEl);

    var bar = el('div', 'bar');
    textEl = el('textarea');
    textEl.placeholder = 'message'; textEl.rows = 1;
    textEl.onkeydown = function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } };
    var sendBtn = el('button', 'iconbtn', '↑'); sendBtn.title = 'send';
    sendBtn.onclick = send;
    bar.appendChild(textEl); bar.appendChild(sendBtn);
    chat.appendChild(bar);
    root.appendChild(chat);
    renderMessages();
  }

  async function send() {
    var text = textEl.value;
    if (!text.trim() || !sharedKey) return;
    var enc = await encryptText(sharedKey, text.trim());
    await postJson('/api/send-message', { roomId: roomId, encryptedPayload: enc.encryptedPayload, iv: enc.iv, senderTag: myTag });
    textEl.value = '';
  }

  function renderMessages() {
    if (!msgsEl) return;
    msgsEl.innerHTML = '';
    var prevTag = null;
    for (var i = 0; i < messages.length; i++) {
      var m = messages[i];
      var isMe = m.senderTag === myTag;
      var row = el('div', 'mrow');
      row.style.justifyContent = isMe ? 'flex-end' : 'flex-start';
      var bubble = el('div', 'bubble');
      bubble.style.background = isMe ? '#2a2a2a' : '#1e1e1e';
      if (m.senderTag !== prevTag) {
        // default name ID, derived the same way as the original app
        bubble.appendChild(el('div', 'label', deriveName(m.senderTag || '', roomId)));
      }
      prevTag = m.senderTag;
      var plain = cache[m.id];
      if (plain === undefined) {
        var dec = el('span', 'dim', 'decrypting...'); dec.style.fontSize = '12px';
        bubble.appendChild(dec);
      } else {
        bubble.appendChild(el('span', 'mtext', plain));
      }
      var time = el('span', 'mtime', tsOffset === null ? '' :
        new Date(m.ts + tsOffset).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
      time.style.textAlign = isMe ? 'right' : 'left';
      bubble.appendChild(time);
      row.appendChild(bubble);
      msgsEl.appendChild(row);
    }
    if (messages.length === 0) {
      // if you change the TTLs in the sketch config, update this line too
      msgsEl.appendChild(el('span', 'dim center60', 'e2e encrypted · messages wipe 48h after last activity · room stays for 90 days'));
    }
    msgsEl.appendChild(bottomEl);
    bottomEl.scrollIntoView({ behavior: 'smooth' });
  }

  async function decryptNew() {
    var changed = false;
    for (var i = 0; i < messages.length; i++) {
      var m = messages[i];
      if (cache[m.id] !== undefined) continue;
      cache[m.id] = await decryptText(sharedKey, m.encryptedPayload, m.iv);
      changed = true;
    }
    if (changed) renderMessages();
  }

  setInterval(async function () {
    if (!sharedKey || !msgsEl) return;
    try {
      var r = await fetch('/api/get-messages?roomId=' + encodeURIComponent(roomId) + '&since=' + lastSeen);
      var data = await r.json();
      if (!data.exists) { expired(); return }
      // map the ESP32's boot-relative clock to this browser's wall clock (once)
      if (tsOffset === null && typeof data.now === 'number') tsOffset = Date.now() - data.now;
      if (data.messages.length > 0) {
        var have = {};
        for (var i = 0; i < messages.length; i++) have[messages[i].id] = 1;
        for (var j = 0; j < data.messages.length; j++) {
          if (!have[data.messages[j].id]) messages.push(data.messages[j]);
        }
        lastSeen = data.messages[data.messages.length - 1].ts;
        renderMessages();
        decryptNew();
      }
    } catch (e) { /* transient network/server hiccup: just try again next tick */ }
  }, 1500);

  init();
}

}
</script></body></html>)~~~";

/* ═══════════════════════ HTTP WIRING ═══════════════════════ */

static void handlePage() {
  server.send_P(200, "text/html", PAGE);
}

static void handleNotFound() {
  server.sendHeader("Location", "/");
  server.send(302, "text/plain", "");
}

void setup() {
  Serial.begin(115200);
  delay(200);

  memset(rooms, 0, sizeof(rooms));

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("whispr-esp32: connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED) { delay(300); Serial.print("."); }
  WiFi.setSleep(false); // kill modem-sleep latency (saves 100-300 ms per request)
  Serial.println();
  Serial.print("whispr-esp32 ready: http://");
  Serial.print(WiFi.localIP());
  Serial.println("/  (remember: E2EE needs HTTPS in front - see README at top)");

  server.on("/", HTTP_GET, handlePage);
  server.on("/api/create-room",  HTTP_POST, handleCreateRoom);
  server.on("/api/room-info",    HTTP_GET,  handleRoomInfo);
  server.on("/api/send-message", HTTP_POST, handleSendMessage);
  server.on("/api/get-messages", HTTP_GET,  handleGetMessages);
  server.onNotFound(handleNotFound);
  server.begin();
}

void loop() {
  server.handleClient();
  static uint32_t lastSweep = 0;
  if (millis() - lastSweep > SWEEP_INTERVAL_MS) { // 32-bit ok: subtraction survives rollover
    lastSweep = millis();
    sweepExpired();
  }
}
