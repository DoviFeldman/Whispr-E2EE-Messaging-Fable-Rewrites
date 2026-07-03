<?php
/* ═══════════════════════════════════════════════════════════════════════════════
 *
 *   ██╗    ██╗██╗  ██╗██╗███████╗██████╗ ██████╗
 *   ██║    ██║██║  ██║██║██╔════╝██╔══██╗██╔══██╗
 *   ██║ █╗ ██║███████║██║███████╗██████╔╝██████╔╝
 *   ██║███╗██║██╔══██║██║╚════██║██╔═══╝ ██╔══██╗
 *   ╚███╔███╔╝██║  ██║██║███████║██║     ██║  ██║
 *    ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═╝     ╚═╝  ╚═╝
 *
 *   whispr — temporary, end-to-end encrypted chat. The whole app in this one file.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  ABOUT
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  No accounts. No sign up, no phone number, no email, no logs. Messages wipe
 *  48 hours after the last activity in a room; rooms stay joinable for 90 days
 *  (both trivially adjustable — see "CHANGE DELETION TIMES HERE" below).
 *  Optional Web Push notifications, zero config — see PUSH NOTIFICATIONS below.
 *
 *  This is a single-file PHP port of the whispr Next.js app. Same UI, same
 *  features, same architecture, and byte-compatible encryption — a PIN typed
 *  into this app derives the exact same room ID and AES key as the original.
 *
 *  Two ways to chat:
 *
 *    • Chat link (main flow) — "create chat link" generates a random 14-char
 *      PIN and gives you a share URL with the PIN in the #hash fragment.
 *      Anyone who opens the link joins the room. Optional password protection.
 *
 *    • PIN chat — type any 4–20 character PIN (letters/numbers, case-sensitive)
 *      and anyone else who enters the same PIN lands in the same room. No limit
 *      on participants. Decide on a PIN beforehand, then create/join
 *      independently from the home page.
 *
 *    • Legacy link chat — the original 2-party mode: each side generates an
 *      ephemeral ECDH P-256 keypair, public keys are relayed through the
 *      server, and both sides derive a shared AES-GCM key. Max 2 participants.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  HOW THE ENCRYPTION WORKS (the server never sees plaintext)
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  All encryption happens in the browser with the Web Crypto API (crypto.subtle),
 *  exactly like the original app:
 *
 *    • PIN chats:    PBKDF2(pin, salt 'whispr-salt-v1', 100,000 iterations,
 *                    SHA-256) → 256-bit AES-GCM key. Everyone with the PIN
 *                    derives the same key. The room ID is base64url(first 12
 *                    bytes of SHA-256('whispr-pin-v1:' + pin)) so the same PIN
 *                    always maps to the same room — but the PIN itself never
 *                    leaves the browser: in share links it lives in the URL
 *                    #hash fragment, which browsers do NOT send to the server.
 *
 *    • Legacy chats: ECDH over P-256. Each side generates an ephemeral keypair,
 *                    uploads only its PUBLIC key, and derives a shared 256-bit
 *                    AES-GCM key locally. The server relays public keys only.
 *
 *    • Messages:     AES-GCM with a fresh random 12-byte IV per message. The
 *                    server stores opaque base64 ciphertext blobs + IVs, plus a
 *                    meaningless sender tag ("A"/"B" or random hex) used to
 *                    align bubbles left/right.
 *
 *    • Passwords:    optional room passwords are hashed with SHA-256 in the
 *                    browser and checked client-side (a courtesy gate, not part
 *                    of the encryption — the E2EE comes from the PIN/ECDH key).
 *
 *  Display names and bubble colors are encrypted inside the message payload, so
 *  the server can't see those either.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  INSTALL — Debian/Ubuntu, ~2 minutes
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  1.  sudo apt install php-cli redis-server          # PHP >= 8.0
 *      (optional: sudo apt install php-redis — the phpredis extension is
 *       auto-detected and used if present; otherwise this file falls back to
 *       its own tiny pure-PHP Redis client. Zero dependencies either way.)
 *
 *  2.  Quick start (PHP's built-in server):
 *
 *          php -S 0.0.0.0:8080 whispr.php
 *
 *      Open http://your-server:8080/ — that's it, the app is live.
 *
 *  3.  Production (nginx + php-fpm) — serve this file like any PHP script:
 *
 *          server {
 *              listen 80;
 *              server_name chat.example.com;
 *              root /var/www/whispr;                  # folder containing whispr.php
 *              index whispr.php;
 *              client_max_body_size 16m;              # raise for bigger file transfers
 *              location ~ \.php$ {
 *                  include snippets/fastcgi-php.conf;
 *                  fastcgi_pass unix:/run/php/php8.2-fpm.sock;
 *              }
 *          }
 *
 *      Apache: just drop whispr.php in the web root (mod_php or php-fpm),
 *      optionally `DirectoryIndex whispr.php`.
 *
 *      File transfers travel inside one JSON message, so for big attachments
 *      raise `post_max_size` (php.ini) and `client_max_body_size` (nginx).
 *      For the PWA install + clipboard buttons you'll want HTTPS (certbot).
 *
 *  4.  Redis on another host / with a password? Set the config below or use
 *      environment variables: WHISPR_REDIS_HOST, WHISPR_REDIS_PORT,
 *      WHISPR_REDIS_PASSWORD, WHISPR_REDIS_DB. Unix sockets work too:
 *      WHISPR_REDIS_HOST=unix:///var/run/redis/redis-server.sock
 *
 *  5.  Run it as a service (systemd) — using the built-in server:
 *
 *          # /etc/systemd/system/whispr.service
 *          [Unit]
 *          Description=whispr
 *          After=network.target redis-server.service
 *          Wants=redis-server.service
 *          [Service]
 *          Environment=PHP_CLI_SERVER_WORKERS=4
 *          ExecStart=/usr/bin/php -S 127.0.0.1:8090 /var/www/whispr/whispr.php
 *          Restart=always
 *          RestartSec=2
 *          [Install]
 *          WantedBy=multi-user.target
 *
 *      127.0.0.1 keeps it private (put nginx/caddy with TLS in front to go
 *      public, or bind 0.0.0.0 to expose it directly). PHP_CLI_SERVER_WORKERS
 *      gives the built-in server a few parallel workers — recommended, since
 *      message polling and push sends share them.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  CHANGE DELETION TIMES HERE  (messages + rooms)
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  The two constants in the CONFIG section below control every expiry in the
 *  app (they are plain seconds, and the UI text updates automatically):
 *
 *      MESSAGES_TTL — how long messages survive after the LAST activity in a
 *                     room (every new message resets the countdown).
 *                     default: 48 * 60 * 60          (48 hours)
 *                     one week:  7 * 24 * 60 * 60
 *                     ten minutes:        10 * 60
 *
 *      ROOM_TTL     — how long a room stays joinable (also refreshed on
 *                     activity). Covers the room itself and the ECDH public
 *                     keys for legacy chats.
 *                     default: 90 * 24 * 60 * 60     (90 days)
 *                     one year: 365 * 24 * 60 * 60
 *                     one day:        24 * 60 * 60
 *
 *  Expiry is enforced by Redis key TTLs (EXPIRE) — nothing else to run, no
 *  cron jobs. Already-stored keys keep the TTL they were written with until
 *  the next message refreshes them.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  PUSH NOTIFICATIONS (Web Push, zero config)
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  In a chat, tap the bell button next to the message box to get a "new
 *  message" alert on that device even when the app is closed. The push payload
 *  never contains message content — just a generic alert with the room link —
 *  so the E2EE guarantee is unchanged. This file implements the Web Push
 *  protocol itself (RFC 8291 aes128gcm message encryption + RFC 8292 VAPID) in
 *  plain PHP with ext-openssl; run `php whispr.php selftest` to check your box
 *  against the official RFC test vector.
 *
 *  Nothing to configure: a VAPID keypair is generated automatically on first
 *  use and kept in Redis (key `whispr:vapid`, no expiry). To use your own keys
 *  instead (e.g. from `npx web-push generate-vapid-keys`), set:
 *
 *      WHISPR_VAPID_PUBLIC_KEY   base64url public key
 *      WHISPR_VAPID_PRIVATE_KEY  base64url private key
 *      WHISPR_VAPID_SUBJECT      mailto:you@example.com
 *
 *  Requirements: HTTPS for the site (browsers only allow service workers +
 *  push on secure origins; http://localhost works for testing) and outbound
 *  HTTPS from this server to the browsers' push services. On iPhone,
 *  notifications only work once the app is added to the home screen (Share →
 *  Add to Home Screen, iOS 16.4+) — open it from the icon, then tap the bell.
 *
 * ─────────────────────────────────────────────────────────────────────────────────
 *  ARCHITECTURE / NOTES
 * ─────────────────────────────────────────────────────────────────────────────────
 *
 *  • Routing is query-string based so no rewrite rules are ever needed:
 *        whispr.php              home (create / join)
 *        whispr.php?app          chat list (PWA start page)
 *        whispr.php?room=ID#pin  a chat room (the #pin part stays in-browser)
 *        whispr.php?p#pin        PIN-link gateway (share links point here)
 *        whispr.php?api=...      the 8 JSON API endpoints
 *        whispr.php?asset=...    manifest / service worker / icon
 *
 *  • Redis keys (same schema as the original app):
 *        room:{id}:meta             JSON room metadata          TTL = ROOM_TTL
 *        room:{id}:messages         list of encrypted messages  TTL = MESSAGES_TTL
 *        room:{id}:privateMessages  list of encrypted privates  TTL = MESSAGES_TTL
 *        room:{id}:key:A / :key:B   ECDH public keys (legacy)   TTL = ROOM_TTL
 *        room:{id}:push             hash tag → push subscription TTL = ROOM_TTL
 *        whispr:vapid               auto-generated VAPID keypair (no TTL)
 *
 *  • Polling, not websockets: clients poll every 1.5 s with a `since`
 *    timestamp. Boring, robust, and works behind any proxy.
 *
 *  • Divergences from the original (cosmetic only): URLs use query strings
 *    instead of path segments, and the PNG icon (notifications + home screen)
 *    is pre-rendered and embedded in this file instead of rendered server-side.
 *
 *  • This file is organized top-to-bottom as:
 *        CONFIG → Redis client → helpers → API endpoints → PWA assets
 *        → shared client JS (crypto) → the four pages → router (at the end)
 *
 * ═══════════════════════════════════════════════════════════════════════════════ */


/* ═══════════════════════════════════════════════════════════════════════════════
 *  CONFIG
 * ═══════════════════════════════════════════════════════════════════════════════ */

/* ── CHANGE DELETION TIMES HERE ──────────────────────────────────────────────── */
const MESSAGES_TTL = 48 * 60 * 60;      // messages wipe this long after last activity (seconds)
const ROOM_TTL     = 90 * 24 * 60 * 60; // rooms stay joinable this long (seconds)
/* ───────────────────────────────────────────────────────────────────────────── */

// Redis connection — edit here or set the WHISPR_REDIS_* environment variables.
define('REDIS_HOST',     getenv('WHISPR_REDIS_HOST')     ?: '127.0.0.1'); // or 'unix:///var/run/redis/redis-server.sock'
define('REDIS_PORT',     (int)(getenv('WHISPR_REDIS_PORT') ?: 6379));
define('REDIS_PASSWORD', getenv('WHISPR_REDIS_PASSWORD') ?: '');          // '' = no AUTH
define('REDIS_DB',       (int)(getenv('WHISPR_REDIS_DB')   ?: 0));

// Web Push (see PUSH NOTIFICATIONS above) — VAPID keys auto-generate into Redis;
// set WHISPR_VAPID_PUBLIC_KEY / WHISPR_VAPID_PRIVATE_KEY to bring your own.
define('VAPID_SUBJECT', getenv('WHISPR_VAPID_SUBJECT') ?: 'mailto:admin@whispr.local');


/* ═══════════════════════════════════════════════════════════════════════════════
 *  REDIS LAYER
 *  Uses the phpredis extension when installed; otherwise falls back to MiniRedis,
 *  a ~80-line pure-PHP RESP2 client over a plain socket (zero dependencies).
 * ═══════════════════════════════════════════════════════════════════════════════ */

class MiniRedis {
    private $fp;

    public function __construct(string $host, int $port, string $password, int $db) {
        // unix:// sockets are passed straight through; otherwise tcp://host:port
        $addr = str_starts_with($host, 'unix://') ? $host : "tcp://{$host}:{$port}";
        $this->fp = @stream_socket_client($addr, $errno, $errstr, 2.0); // 2 s connect timeout
        if (!$this->fp) throw new RuntimeException("redis connect failed: {$errstr}");
        stream_set_timeout($this->fp, 5);                               // 5 s read timeout
        if ($password !== '') $this->cmd('AUTH', $password);
        if ($db !== 0)        $this->cmd('SELECT', (string)$db);
    }

    /** Send one command and return its reply (string | int | array | null). */
    public function cmd(...$args) {
        // Always the multibulk form — binary-safe for any argument bytes.
        $out = '*' . count($args) . "\r\n";
        foreach ($args as $a) { $a = (string)$a; $out .= '$' . strlen($a) . "\r\n{$a}\r\n"; }
        $this->writeAll($out);
        return $this->readReply();
    }

    private function writeAll(string $buf): void {
        // fwrite can short-write on big buffers (multi-MB file messages) — loop it.
        for ($off = 0, $len = strlen($buf); $off < $len;) {
            $n = fwrite($this->fp, $off === 0 ? $buf : substr($buf, $off));
            if ($n === false || $n === 0) throw new RuntimeException('redis write failed');
            $off += $n;
        }
    }

    private function readLine(): string {
        $line = '';
        while (!str_ends_with($line, "\r\n")) {
            $chunk = fgets($this->fp);
            if ($chunk === false) throw new RuntimeException('redis read failed');
            $line .= $chunk;
        }
        return substr($line, 0, -2);
    }

    private function readBytes(int $n): string {
        // Bulk bodies must be read length-driven — fread returns short on socket buffering.
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = fread($this->fp, $n - strlen($buf));
            if ($chunk === false || $chunk === '') throw new RuntimeException('redis read failed');
            $buf .= $chunk;
        }
        return $buf;
    }

    private function readReply() {
        $line = $this->readLine();
        $rest = substr($line, 1);
        switch ($line[0]) {
            case '+': return $rest;                                  // simple string
            case '-': throw new RuntimeException("redis: {$rest}");  // error
            case ':': return (int)$rest;                             // integer
            case '$':                                                // bulk string
                $len = (int)$rest;
                if ($len === -1) return null;
                return substr($this->readBytes($len + 2), 0, -2);    // body + trailing \r\n
            case '*':                                                // array
                $count = (int)$rest;
                if ($count === -1) return null;
                $items = [];
                for ($i = 0; $i < $count; $i++) $items[] = $this->readReply();
                return $items;
        }
        throw new RuntimeException('redis protocol error');
    }
}

class Store {
    private $ext  = null; // phpredis \Redis instance
    private $mini = null; // MiniRedis fallback

    public function __construct() {
        if (extension_loaded('redis')) {
            $r = new Redis();
            $host = str_starts_with(REDIS_HOST, 'unix://') ? substr(REDIS_HOST, 7) : REDIS_HOST;
            $r->connect($host, str_starts_with(REDIS_HOST, 'unix://') ? 0 : REDIS_PORT, 2.0);
            if (REDIS_PASSWORD !== '') $r->auth(REDIS_PASSWORD);
            if (REDIS_DB !== 0)        $r->select(REDIS_DB);
            $this->ext = $r;
        } else {
            $this->mini = new MiniRedis(REDIS_HOST, REDIS_PORT, REDIS_PASSWORD, REDIS_DB);
        }
    }

    /** Run a raw Redis command through whichever backend is active. nil → null. */
    public function cmd(...$args) {
        if ($this->ext) {
            $this->ext->clearLastError();
            $res = $this->ext->rawCommand(...$args);
            if ($res === false && $this->ext->getLastError() !== null) {
                throw new RuntimeException('redis: ' . $this->ext->getLastError());
            }
            return $res === false ? null : $res;
        }
        return $this->mini->cmd(...$args);
    }
}

function store(): Store {
    static $s = null;
    return $s ??= new Store();
}

/** Extend TTLs on every new message (same semantics as the original touchRoom). */
function touch_room(string $roomId): void {
    store()->cmd('EXPIRE', "room:{$roomId}:meta",            (string)ROOM_TTL);
    store()->cmd('EXPIRE', "room:{$roomId}:messages",        (string)MESSAGES_TTL);
    store()->cmd('EXPIRE', "room:{$roomId}:privateMessages", (string)MESSAGES_TTL);
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  SMALL HELPERS
 * ═══════════════════════════════════════════════════════════════════════════════ */

/** Emit JSON and stop. */
function jout($data, int $code = 200): void {
    http_response_code($code);
    header('Content-Type: application/json');
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
}

/** Like jout(), but keeps running $after (push sends) once the client has its response. */
function jout_then($data, callable $after): void {
    ignore_user_abort(true);
    http_response_code(200);
    header('Content-Type: application/json');
    header('Connection: close');
    $body = json_encode($data, JSON_UNESCAPED_SLASHES);
    header('Content-Length: ' . strlen($body));
    echo $body;
    if (function_exists('fastcgi_finish_request')) fastcgi_finish_request(); // php-fpm: fully detach
    else { while (ob_get_level() > 0) @ob_end_flush(); @flush(); }           // php -S: at least flush the body out
    try { $after(); } catch (Throwable $e) {}
    exit;
}

/** Parse the JSON request body (returns [] on garbage). */
function body_json(): array {
    $d = json_decode(file_get_contents('php://input'), true);
    return is_array($d) ? $d : [];
}

/** Milliseconds since epoch, as an int — matches JS Date.now(). */
function now_ms(): int {
    return (int)floor(microtime(true) * 1000);
}

/** base64url with no padding — matches Node's base64url encoding. */
function b64url(string $bytes): string {
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

/** Random base-36 suffix, mirrors JS Math.random().toString(36).slice(2). */
function rand36(int $len = 11): string {
    $chars = '0123456789abcdefghijklmnopqrstuvwxyz';
    $out = '';
    for ($i = 0; $i < $len; $i++) $out .= $chars[random_int(0, 35)];
    return $out;
}

/** URL path of this script — works at "/whispr.php", in subdirectories, and under php -S. */
function self_base(): string {
    $s = $_SERVER['SCRIPT_NAME'] ?? '';
    if ($s === '' || substr($s, -4) !== '.php') $s = '/' . basename(__FILE__);
    return $s;
}

/** Human label for a TTL, used in UI copy ("48h", "90 days", ...). */
function ttl_human(int $s): string {
    if ($s % 86400 === 0 && $s >= 259200) return ($s / 86400) . ' days';
    if ($s % 3600 === 0 && $s >= 3600)    return ($s / 3600) . 'h';
    if ($s % 60 === 0 && $s >= 60)        return ($s / 60) . 'min';
    return $s . 's';
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  WEB PUSH — RFC 8291 (aes128gcm payload encryption) + RFC 8292 (VAPID) in
 *  plain PHP. Needs only ext-openssl (ext-curl to send in parallel). The push
 *  payload is a generic "new message" ping — never message content — so the
 *  E2EE guarantee is untouched.
 * ═══════════════════════════════════════════════════════════════════════════════ */

function b64url_decode(string $s): string {
    return base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4));
}

/** HGETALL as an assoc array (phpredis rawCommand and MiniRedis both reply with a flat list). */
function hgetall_assoc(string $key): array {
    $raw = store()->cmd('HGETALL', $key);
    if (!is_array($raw)) return [];
    if ($raw !== [] && array_keys($raw) !== range(0, count($raw) - 1)) return $raw; // already associative
    $out = [];
    for ($i = 0; $i + 1 < count($raw); $i += 2) $out[$raw[$i]] = $raw[$i + 1];
    return $out;
}

/* ── P-256 key plumbing: raw point/scalar ⇄ PEM via fixed DER templates ──────── */

// SubjectPublicKeyInfo header for an uncompressed P-256 point (the 65 bytes follow it)
const P256_SPKI_PREFIX = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";

function ec_pub_pem(string $point65): string {
    return "-----BEGIN PUBLIC KEY-----\n"
         . chunk_split(base64_encode(P256_SPKI_PREFIX . $point65), 64, "\n")
         . "-----END PUBLIC KEY-----\n";
}

/** RFC 5915 ECPrivateKey for P-256 — every field is fixed-size, so the DER is a template. */
function ec_priv_pem(string $d32, string $point65): string {
    $der = "\x30\x77\x02\x01\x01\x04\x20" . $d32
         . "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
         . "\xa1\x44\x03\x42\x00" . $point65;
    return "-----BEGIN EC PRIVATE KEY-----\n"
         . chunk_split(base64_encode($der), 64, "\n")
         . "-----END EC PRIVATE KEY-----\n";
}

/** Generate a P-256 keypair as base64url raw scalar + uncompressed point (VAPID key format). */
function ec_generate_keys(): array {
    $key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    if ($key === false) throw new RuntimeException('openssl_pkey_new failed');
    $d = openssl_pkey_get_details($key)['ec'];
    $pad = fn(string $b) => str_pad($b, 32, "\x00", STR_PAD_LEFT);
    return [
        'pub'  => b64url("\x04" . $pad($d['x']) . $pad($d['y'])),
        'priv' => b64url($pad($d['d'])),
    ];
}

/** The VAPID keypair: env override, else auto-generated once into Redis. Null = push unavailable. */
function vapid_keys(): ?array {
    static $cached = false;
    if ($cached !== false) return $cached;
    $envPub  = getenv('WHISPR_VAPID_PUBLIC_KEY')  ?: '';
    $envPriv = getenv('WHISPR_VAPID_PRIVATE_KEY') ?: '';
    if ($envPub !== '' && $envPriv !== '') return $cached = ['pub' => $envPub, 'priv' => $envPriv];
    if (!extension_loaded('openssl')) return $cached = null;
    try {
        $stored = store()->cmd('GET', 'whispr:vapid');
        if ($stored === null) {
            // NX so two racing first-requests can't clobber each other's keypair
            store()->cmd('SET', 'whispr:vapid', json_encode(ec_generate_keys()), 'NX');
            $stored = store()->cmd('GET', 'whispr:vapid');
        }
        $j = json_decode((string)$stored, true);
        return $cached = (is_array($j) && isset($j['pub'], $j['priv'])) ? $j : null;
    } catch (Throwable $e) {
        return $cached = null; // no Redis → pages still render, notifications just stay off
    }
}

/** ECDSA DER signature → the raw 64-byte r‖s form JOSE/JWT uses. */
function ecdsa_der_to_raw(string $der): string {
    $int = function (int &$p) use ($der): string {
        $len = ord($der[$p + 1]);                        // 0x02 <len> <bytes>
        $v = ltrim(substr($der, $p + 2, $len), "\x00");
        $p += 2 + $len;
        return str_pad($v, 32, "\x00", STR_PAD_LEFT);
    };
    $p = 2; // skip the SEQUENCE header (total length always < 128 bytes for P-256)
    return $int($p) . $int($p);
}

/** Signed VAPID JWT for one push-service origin (RFC 8292). */
function vapid_jwt(string $audience, array $vapid): string {
    $seg = fn(array $a) => b64url(json_encode($a, JSON_UNESCAPED_SLASHES));
    $input = $seg(['typ' => 'JWT', 'alg' => 'ES256']) . '.'
           . $seg(['aud' => $audience, 'exp' => time() + 12 * 3600, 'sub' => VAPID_SUBJECT]);
    $pem = ec_priv_pem(b64url_decode($vapid['priv']), b64url_decode($vapid['pub']));
    if (!openssl_sign($input, $der, $pem, OPENSSL_ALGO_SHA256)) throw new RuntimeException('vapid sign failed');
    return $input . '.' . b64url(ecdsa_der_to_raw($der));
}

/**
 * Encrypt a push payload for one subscription (RFC 8291, aes128gcm).
 * $testKeyPem/$testSalt exist only so `php whispr.php selftest` can replay the
 * RFC's official test vector — real sends always use a fresh ephemeral key.
 */
function webpush_encrypt(string $payload, string $p256dhB64, string $authB64, ?string $testKeyPem = null, ?string $testSalt = null): string {
    $uaPub = b64url_decode($p256dhB64); // browser's public key (65-byte uncompressed point)
    $auth  = b64url_decode($authB64);   // browser's 16-byte auth secret
    if (strlen($uaPub) !== 65 || strlen($auth) !== 16) throw new RuntimeException('bad subscription keys');

    // Ephemeral application-server keypair + ECDH shared secret with the browser
    $asKey = $testKeyPem !== null
        ? openssl_pkey_get_private($testKeyPem)
        : openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    if ($asKey === false) throw new RuntimeException('ec keygen failed');
    $d = openssl_pkey_get_details($asKey)['ec'];
    $pad = fn(string $b) => str_pad($b, 32, "\x00", STR_PAD_LEFT);
    $asPub = "\x04" . $pad($d['x']) . $pad($d['y']);
    $shared = openssl_pkey_derive(ec_pub_pem($uaPub), $asKey);
    if ($shared === false) throw new RuntimeException('ecdh failed');

    // HKDF chain exactly as RFC 8291 §3.3–3.4
    $ikm   = hash_hkdf('sha256', $shared, 32, "WebPush: info\x00" . $uaPub . $asPub, $auth);
    $salt  = $testSalt ?? random_bytes(16);
    $cek   = hash_hkdf('sha256', $ikm, 16, "Content-Encoding: aes128gcm\x00", $salt);
    $nonce = hash_hkdf('sha256', $ikm, 12, "Content-Encoding: nonce\x00", $salt);

    $cipher = openssl_encrypt($payload . "\x02", 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, $tag); // 0x02 = last-record delimiter
    if ($cipher === false) throw new RuntimeException('aes-gcm failed');

    // aes128gcm body: salt ‖ record size ‖ keyid length ‖ as_public ‖ ciphertext‖tag
    return $salt . pack('N', 4096) . chr(65) . $asPub . $cipher . $tag;
}

function webpush_origin(string $endpoint): string {
    $p = parse_url($endpoint);
    return ($p['scheme'] ?? 'https') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
}

/** @param array $jwts per-origin JWT cache (signing is per push service, not per subscriber) */
function webpush_headers(string $endpoint, array $vapid, array &$jwts): array {
    $origin = webpush_origin($endpoint);
    $jwts[$origin] ??= vapid_jwt($origin, $vapid);
    return [
        'Authorization: vapid t=' . $jwts[$origin] . ', k=' . $vapid['pub'],
        'Content-Encoding: aes128gcm',
        'Content-Type: application/octet-stream',
        'TTL: 86400',
        'Urgency: high',
    ];
}

/**
 * Send one payload to many subscriptions, in parallel where curl allows it.
 * Returns tag → HTTP status (0 = transport/crypto error). Never throws.
 */
function webpush_send_all(array $subsByTag, string $payload, array $vapid): array {
    $statuses = [];
    $jwts = [];
    $mh = function_exists('curl_multi_init') ? curl_multi_init() : null;
    $handles = [];

    foreach ($subsByTag as $tag => $sub) {
        try {
            $headers = webpush_headers($sub['endpoint'], $vapid, $jwts);
            $body    = webpush_encrypt($payload, $sub['keys']['p256dh'], $sub['keys']['auth']);
        } catch (Throwable $e) { $statuses[$tag] = 0; continue; }

        if ($mh === null) { // no ext-curl — slower sequential fallback over streams
            $ctx = stream_context_create(['http' => [
                'method' => 'POST', 'header' => implode("\r\n", $headers),
                'content' => $body, 'timeout' => 6, 'ignore_errors' => true,
            ]]);
            @file_get_contents($sub['endpoint'], false, $ctx);
            preg_match('#\s(\d{3})\s#', $http_response_header[0] ?? '', $m);
            $statuses[$tag] = (int)($m[1] ?? 0);
            continue;
        }

        $ch = curl_init($sub['endpoint']);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT        => 6,
        ]);
        curl_multi_add_handle($mh, $ch);
        $handles[$tag] = $ch;
    }

    if ($mh !== null) {
        do {
            curl_multi_exec($mh, $running);
            if ($running) curl_multi_select($mh, 0.5);
        } while ($running > 0);
        foreach ($handles as $tag => $ch) {
            $statuses[$tag] = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
        curl_multi_close($mh);
    }
    return $statuses;
}

/**
 * Best-effort push to everyone subscribed in the room except the sender.
 * The payload is generic on purpose — it never contains message content, so
 * E2EE holds. If $onlyTags is given (private messages), only those members
 * are notified. Mirrors lib/push.js notifyRoom() in the original app.
 */
function notify_room(string $roomId, ?string $senderTag, ?array $onlyTags = null): void {
    try {
        $vapid = vapid_keys();
        if (!$vapid) return;
        $key = "room:{$roomId}:push";
        $targets = [];
        foreach (hgetall_assoc($key) as $tag => $stored) {
            if ($tag === $senderTag) continue;
            if ($onlyTags !== null && !in_array($tag, $onlyTags, true)) continue;
            $sub = json_decode($stored, true);
            if (is_array($sub) && !empty($sub['endpoint']) && !empty($sub['keys']['p256dh']) && !empty($sub['keys']['auth'])) {
                $targets[$tag] = $sub;
            }
        }
        if (!$targets) return;
        $payload = json_encode([
            'title'  => 'whispr',
            'body'   => 'new message',
            'roomId' => $roomId,
            'url'    => self_base() . '?room=' . rawurlencode($roomId),
        ], JSON_UNESCAPED_SLASHES);
        foreach (webpush_send_all($targets, $payload, $vapid) as $tag => $status) {
            if ($status === 404 || $status === 410) store()->cmd('HDEL', $key, $tag); // subscription expired or unsubscribed
        }
    } catch (Throwable $e) {
        // Push must never break message sending
    }
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  API — the 8 endpoints, same JSON shapes and Redis operations as the original
 *  (app/api/&ast;/route.js). Dispatched from the router at the bottom of the file.
 * ═══════════════════════════════════════════════════════════════════════════════ */

function handle_api(string $api): void {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    try {
        switch ($api) {
            case 'create-room':          if ($method === 'POST') api_create_room();          break;
            case 'room-info':            if ($method === 'GET')  api_room_info();            break;
            case 'exchange-key':         if ($method === 'POST') api_exchange_key_post();
                                         if ($method === 'GET')  api_exchange_key_get();     break;
            case 'send-message':         if ($method === 'POST') api_send_message();         break;
            case 'get-messages':         if ($method === 'GET')  api_get_messages();         break;
            case 'send-private-message': if ($method === 'POST') api_send_private_message(); break;
            case 'get-private-messages': if ($method === 'GET')  api_get_private_messages(); break;
            case 'subscribe':            if ($method === 'POST') api_subscribe();            break;
            default: jout(['error' => 'not found'], 404);
        }
        jout(['error' => 'method not allowed'], 405); // fell through: wrong method
    } catch (Throwable $e) {
        jout(['error' => 'server error'], 500); // e.g. Redis unreachable
    }
}

function api_create_room(): void {
    try {
        $b = body_json();
        $passwordHash = $b['passwordHash'] ?? null;
        $pinRoomId    = $b['pinRoomId'] ?? null;

        // PIN-based room: deterministic room ID derived from the PIN client-side.
        // SET NX so joining an existing pin room is a no-op.
        if ($pinRoomId) {
            $meta = json_encode([
                'createdAt'    => now_ms(),
                'isPinRoom'    => true,
                'hasPassword'  => (bool)$passwordHash,
                'passwordHash' => $passwordHash ?: null,
            ]);
            store()->cmd('SET', "room:{$pinRoomId}:meta", $meta, 'EX', (string)ROOM_TTL, 'NX');
            jout(['roomId' => $pinRoomId]);
        }

        // Regular (legacy ECDH) room
        $roomId = b64url(random_bytes(12));
        $meta = json_encode([
            'createdAt'    => now_ms(),
            'hasPassword'  => (bool)$passwordHash,
            'passwordHash' => $passwordHash ?: null,
        ]);
        store()->cmd('SET', "room:{$roomId}:meta", $meta, 'EX', (string)ROOM_TTL);
        store()->cmd('DEL', "room:{$roomId}:messages");

        jout(['roomId' => $roomId]);
    } catch (Throwable $e) {
        jout(['error' => 'Failed to create room'], 500);
    }
}

function api_room_info(): void {
    $roomId = $_GET['roomId'] ?? '';
    if ($roomId === '') jout(['error' => 'Missing roomId'], 400);

    $meta = store()->cmd('GET', "room:{$roomId}:meta");
    if ($meta === null) jout(['exists' => false]);

    $parsed = json_decode($meta, true) ?: [];
    jout([
        'exists'       => true,
        'hasPassword'  => (bool)($parsed['hasPassword'] ?? false),
        'passwordHash' => $parsed['passwordHash'] ?? null,
        'isPinRoom'    => (bool)($parsed['isPinRoom'] ?? false),
    ]);
}

function api_exchange_key_post(): void {
    $b = body_json();
    $roomId = $b['roomId'] ?? '';
    $tag    = $b['tag'] ?? '';
    $pubKey = $b['pubKey'] ?? '';
    if ($roomId === '' || $tag === '' || $pubKey === '') jout(['error' => 'bad input'], 400);

    $meta = store()->cmd('GET', "room:{$roomId}:meta");
    if ($meta === null) jout(['error' => 'no room'], 404);

    // Store the EC public key (not a secret)
    store()->cmd('SET', "room:{$roomId}:key:{$tag}", $pubKey, 'EX', (string)ROOM_TTL);
    jout(['ok' => true]);
}

function api_exchange_key_get(): void {
    $roomId = $_GET['roomId'] ?? '';
    $a = store()->cmd('GET', "room:{$roomId}:key:A");
    $b = store()->cmd('GET', "room:{$roomId}:key:B");
    jout(['A' => $a ?: null, 'B' => $b ?: null]);
}

function api_send_message(): void {
    try {
        $b = body_json();
        $roomId           = $b['roomId'] ?? '';
        $encryptedPayload = $b['encryptedPayload'] ?? '';
        $senderTag        = $b['senderTag'] ?? null;
        $iv               = $b['iv'] ?? null;

        if ($roomId === '' || $encryptedPayload === '') jout(['error' => 'Missing fields'], 400);

        $meta = store()->cmd('GET', "room:{$roomId}:meta");
        if ($meta === null) jout(['error' => 'Room not found'], 404);

        $now = now_ms();
        $message = [
            'id'               => $now . rand36(),  // string, mirrors Date.now()+random36
            // Server only ever sees encrypted blobs — never plaintext
            'encryptedPayload' => $encryptedPayload,
            'iv'               => $iv,
            'senderTag'        => $senderTag,       // just "A"/"B" or random hex, not an identity
            'ts'               => $now,
        ];

        store()->cmd('RPUSH', "room:{$roomId}:messages", json_encode($message, JSON_UNESCAPED_SLASHES));
        touch_room($roomId);

        // Respond first, then push — notifications must never slow or break sending
        jout_then(['ok' => true], fn() => notify_room($roomId, is_string($senderTag) ? $senderTag : null));
    } catch (Throwable $e) {
        jout(['error' => 'Failed to send'], 500);
    }
}

function api_get_messages(): void {
    $roomId = $_GET['roomId'] ?? '';
    $since  = (int)($_GET['since'] ?? '0');
    if ($roomId === '') jout(['error' => 'Missing roomId'], 400);

    $meta = store()->cmd('GET', "room:{$roomId}:meta");
    if ($meta === null) jout(['exists' => false, 'messages' => []]);

    $raw = store()->cmd('LRANGE', "room:{$roomId}:messages", '0', '-1') ?: [];
    $messages = [];
    foreach ($raw as $m) {
        $msg = json_decode($m, true);
        if (is_array($msg) && ($msg['ts'] ?? 0) > $since) $messages[] = $msg;
    }

    jout(['exists' => true, 'messages' => $messages]);
}

function api_send_private_message(): void {
    try {
        $b = body_json();
        $roomId           = $b['roomId'] ?? '';
        $encryptedPayload = $b['encryptedPayload'] ?? '';
        $iv               = $b['iv'] ?? null;
        $senderTag        = $b['senderTag'] ?? null;
        $members          = $b['members'] ?? null;

        if ($roomId === '' || $encryptedPayload === '' || !is_array($members) || count($members) !== 2) {
            jout(['error' => 'Missing fields'], 400);
        }
        if (!in_array($senderTag, $members, true)) jout(['error' => 'Sender not a member'], 400);

        $meta = store()->cmd('GET', "room:{$roomId}:meta");
        if ($meta === null) jout(['error' => 'Room not found'], 404);

        $members = array_values($members);
        sort($members);
        $now = now_ms();
        $message = [
            'id'               => $now . rand36(),
            // Server only ever sees encrypted blobs — never plaintext
            'encryptedPayload' => $encryptedPayload,
            'iv'               => $iv,
            'senderTag'        => $senderTag,
            // The two senderTags allowed to see this private message (sorted, server-visible only)
            'members'          => $members,
            'ts'               => $now,
        ];

        store()->cmd('RPUSH', "room:{$roomId}:privateMessages", json_encode($message, JSON_UNESCAPED_SLASHES));
        touch_room($roomId);

        // Only the two private-chat members get the push
        jout_then(['ok' => true], fn() => notify_room($roomId, is_string($senderTag) ? $senderTag : null, $members));
    } catch (Throwable $e) {
        jout(['error' => 'Failed to send'], 500);
    }
}

function api_get_private_messages(): void {
    $roomId = $_GET['roomId'] ?? '';
    $tag    = $_GET['tag'] ?? '';
    $since  = (int)($_GET['since'] ?? '0');
    if ($roomId === '' || $tag === '') jout(['error' => 'Missing roomId or tag'], 400);

    $meta = store()->cmd('GET', "room:{$roomId}:meta");
    if ($meta === null) jout(['exists' => false, 'messages' => []]);

    $raw = store()->cmd('LRANGE', "room:{$roomId}:privateMessages", '0', '-1') ?: [];
    $messages = [];
    foreach ($raw as $m) {
        $msg = json_decode($m, true);
        if (!is_array($msg)) continue;
        // Only ever return a private message to one of its two participants. This filter is
        // the whole privacy guarantee: non-members never receive the bytes.
        if (!is_array($msg['members'] ?? null) || !in_array($tag, $msg['members'], true)) continue;
        if (($msg['ts'] ?? 0) > $since) $messages[] = $msg;
    }

    jout(['exists' => true, 'messages' => $messages]);
}

function api_subscribe(): void {
    try {
        $b      = body_json();
        $roomId = $b['roomId'] ?? '';
        $tag    = $b['tag'] ?? '';
        $sub    = $b['subscription'] ?? null;
        if ($roomId === '' || $tag === '' || !is_array($sub) || empty($sub['endpoint'])) {
            jout(['error' => 'Missing fields'], 400);
        }

        $meta = store()->cmd('GET', "room:{$roomId}:meta");
        if ($meta === null) jout(['error' => 'Room not found'], 404);

        $key = "room:{$roomId}:push";

        // Same device may rejoin with a new tag (PIN rooms) — drop its stale entries
        foreach (hgetall_assoc($key) as $t => $stored) {
            $s = json_decode($stored, true);
            if ($t !== $tag && ($s['endpoint'] ?? null) === $sub['endpoint']) {
                store()->cmd('HDEL', $key, $t);
            }
        }

        store()->cmd('HSET', $key, $tag, json_encode($sub, JSON_UNESCAPED_SLASHES));
        store()->cmd('EXPIRE', $key, (string)ROOM_TTL);

        jout(['ok' => true]);
    } catch (Throwable $e) {
        jout(['error' => 'Failed to subscribe'], 500);
    }
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  PWA ASSETS — manifest, service worker, icon (ported from public/)
 * ═══════════════════════════════════════════════════════════════════════════════ */

// 192x192 PNG of the icon, pre-rendered (rsvg-convert on the SVG below) and
// embedded so there is no image library dependency -- Android notification
// icons and iOS home-screen icons don't accept SVG.
const ICON_PNG_B64 =
    'iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAAABmJLR0QA/wD/AP+gvaeTAAAOtklEQVR4nO3dX2wcV70H8O+Z'
  . 'tR3vEv+ZXdMkTu3Gbv7YbSKcOM69SMnlKpWACF6qNkIIChJUfQDeSpGogBeekIrES7lXur33ShWgQvpwBeoF2gcQBGjSOEkT'
  . '222cpI6bf27s7KztxLvZeM/hwXG62cyfM/tn1vH5fp7qnbOzv7bz3fnNzJlZgWjEUqnULinlLqXUViFEH4AeAJ8A0AKgHYCI'
  . 'qBZaGRSADIB5ADcBTCil3hdCjEsph2dnZ08AKNS6iJptdK2trclYLPYlAAcA/BuAtlp9Fq1KGQB/AfD/hULh0NzcXLoWH1Lt'
  . 'AAjbtg8IIZ5VSn0BQFOV109muiWEeEMp9YrjOH/A0t6jKqoVAMu27S8IIX6klNpdpXUSuTmtlHopk8n8ElVokSoOgG3b+wC8'
  . 'DGBHpesiCuFdIcS30un03ytZSdkBaGlpSTU2Nr6klPp6JeshqoBSSv2vlPKFco8RytpwU6nUHinla1g6k0NUbxcBfNlxnL+F'
  . 'fWMs7Bts235BKfUrAKmw7yWqkTYAzyQSiYVsNvuPMG8ME4CYbds/B/B9AFaYDyGKQAzAZ+Px+EO5XE77TJFuC7Smvb39F0KI'
  . 'p8sujyg6hxzH+SqAfNBAnQBYtm2/BuBgxWURRef/HMd5GgGnSgNboGQy+TMA36hWVUQR6bvTDr3hN8g3ALZtfw/AD6paFlF0'
  . 'dicSiRt+B8aeLVAqlfoXKeVfATTWpDSiaCwC+HevU6SuAWhpaUk1NDScANBVy8qIIjJZKBR2uV0scz2d2djY+BK48dPq8Yhl'
  . 'WT9xW3DfHsC27b1YmobK6Q20mkghxN50On3P8UDpHiAG4Ofgxk+rj6WUehkl2/w9f9i2fRCc1Umr185kMvlk8QvFARAAXoi2'
  . 'HqJoKaV+gKIO524AbNs+AGBXPYoiitBAMpn83PIfdwMghHi2PvUQRUspdXdmgwDu3sB+BcCaulVFFJ2cUmpDJpPJWABw5+kN'
  . '3PjJFM2WZR0EPm6BDtSxGKJ6+DywFIAYgH31rYUoWkqp/QBiIpVKDUkpj9a7IKKoSSl3W1LKwXoXQlQPsVhsl6WU2lrvQojq'
  . 'QSm11RJCbKt3IUR1ss0CsKneVRDVSY8FoLXeVRDVSauFpefzE5moxcLSj1QQmajFAtBQ7yqI6qSBjzgkozEAZDQGgIzGAJDR'
  . 'GAAyGgNARmMAyGgMABmNASCjMQBkNAaAjMYAkNEYADIaA0BGYwDIaAwAGY0BIKMxAGQ0BoCMxgCQ0RgAMhoDQEZjAMhoDAAZ'
  . 'jQEgozEAZDQGgIzGAJDRGAAyGgNARmMAyGgMABmNASCjMQBkNAaAjMYAkNEYADIaA0BGYwDIaAwAGc3oH8neu3cvNm7c6DtG'
  . 'SolDhw5FVFF1HTx4EJbl/x13+fJlHD58OKKKVh6jA9Db24tnnnkmcNzhw4dx9erVCCqqns7OTjz33HOB41599VWjA2B0CzQ6'
  . 'Oqo1rq+vr8aVVJ9uzbr/DVYrowMwNjaGQqEQOG61BkBKiffeey+CalYuowOQzWbxwQcfBI577LHHIqimunRqPnfuHLLZbATV'
  . 'rFxGBwAARkZGAsf09vaiqakpgmqqo6mpCT09PYHjdP7dVzvjA6DTA+tuUCuFbmBN7/8BBkD7W7C/v7/GlVSPbq1jY2M1rmTl'
  . 'Mz4A169fx9TUVOC4B+lAWKfWq1evYmZmJoJqVjbjAwDo7QUepD2ATgDY/y9hAKC3MWzYsAFtbW0RVFOZ1tZWbNiwIXAc+/8l'
  . 'DAD0AiCEwLZt2yKopjL9/f0QQgSO4x5gCQMA4MMPP8Tc3FzguAfhOECnxvn5eVy8eDGCalY+BgCAUkrrjMiDcBygU+PIyAik'
  . 'lBFUs/IxAHfo9MR9fX2BsyvrSQiBrVu3Bo5j//+xlft/M2I6PfHatWvR2dkZQTXlefjhh9HS0hI4jv3/xxiAO8bHx3H79u3A'
  . 'cSu5DdKpLZ/PY3x8PIJqHgxG3w9QLJ/P48yZM9i+fbvvuL6+Prz11ltlfUZjYyM6Ojp8x1y7dk1rhqobnbNUukE3BQNQZGRk'
  . 'RCsA5XriiSfw/PPP+4558cUX8c4775S1fp09wOnTp8ta92rFFqiIzsFhb28v1qxZU9b6h4aGAscMDg6WtW7dCXs8AL4XA1Bk'
  . 'dHQ08PRgQ0MDNm/eHHrdlmVh586dgeP27NkTet0AsGXLFjQ0+O/QdU/3moQBKKJ7gaicNmjbtm1aZ2i6urqwfv360OvXqWly'
  . 'chLz8/Oh172aMQAlajUxTqf9WVZOG6R7AYzuxQCU0NlIytkDhNmod+/eHXr9OgFg/38/BqCETgDWrVuHZDKpvc61a9eGmkg3'
  . 'ODgY2M8Xs20bDz30UOA47gHuxwCUmJqa0rpRJMxeYGBgALFYTHt8PB4PdSO+zrf/zMyM1o0/pmEAXFS7DQrT/y8L0wbxBpjy'
  . 'MQAudCfG6fLq/+fn53Hr1i3XZWFCo9Nesf93xwC4qObM0K6uLqxbt8512fDwME6ePOm67NFHH9U6zrAsi3uACjAALs6fP4+b'
  . 'N2/6jonH4+jq6gpcl983+ZEjR3DkyBHXZUIIrTNH3d3dSCQSvmMWFha0HgBmIgbAhZQS77//fuA4nYNPr41YSonh4WG8/fbb'
  . 'nu/VOQ7Q+fYfGxvjDTAeGAAPOm1QUAAaGxuxY8cO12Xj4+NwHAfT09OYnJx0HTM4OBjYZvH8f2UYAA/VOBO0Y8cOxONx12XF'
  . 'Mz692qC2trbAeUfs/yvDAHgYGxsLnDe/adMmzw0c8L/6W7zRewUA8J8c19zcjEceecS3xsXFReOfAO2HAfBw69atwANHy7Kw'
  . 'ZcsWz+VePbzjODh79uzdv0dHR3Hjxo1Q6wCWTn8GXWA7d+6c56lWYgB8VXI9wLZtz/n5R48eveegtFAoYHh42HVsf3+/5yxS'
  . 'nfaH/b8/BsCHzt1TXhvh0NCQ5wOqjh49qvUasLSXGRgYCPXZxRgAfwyAD52Dx8cff9z1da/+v1Ao4Pjx4/e9XrpXKOZ1LYEH'
  . 'wJVjAHxkMhlcunTJd0wymbzvRne/u7+8+v1MJnPPcUExt71JR0dH4A32ly9fhuM4vmNMxwAEKOd06ObNm2HbtutYr1bHb1lH'
  . 'Rwe6u7t9P9MNv/2DMQAByrkg5nfmxu+Up9+y0jaIT4CoDgYgQDl7AK/+f3p6GhcuXPBcz/LVYTflBIB7gGAMQACdPrr4fLzf'
  . 'zSx+3/DA0lMbvNqg7du3373oFnT9AQBmZ2dx5coV3zHEAATSeZTImjVrsGnTJgDAzp07PW9n9Ov/g8Y0NTXdnVfU09OD5uZm'
  . '3/WcPn0aSqnAzzMdA6AhzAUxr/Ynn897zv0vduzYMSwuLrouWz624Pn/6mEANIQ5DvA6AD516pTWj1IvLCx4brzL84J4Bqh6'
  . 'GAANZ8+eDZxP09/fj/Xr13s+Pj3M8z692qCNGzeis7Mz8AA4n8/j/Pnz2p9nMgZAw+LiYuANMt3d3di/f7/ncp3+f5nfwfK+'
  . 'ffsC70TTmclKSxgATUEthRACTz75pOuyS5cuBV5RLjY5Oen5CJOnnnoq8CYZ9v/6GABNOhtVe3u76+tBpz/DvMfrCnMx9v/6'
  . 'GABNOk+O9lLO8/7DtEzFpJS8ASYEBkDTwsICJiYmQr8vl8vh1KlTod938uTJsm5kmZiYCHyiBX2MAQihnNbixIkTZR2Q5vN5'
  . 'vPvuu6Hfx/YnHAYghHIOLsvp/yt5LwMQDgMQQjmzK48dO1b25/k9M8gLzwCFwwCEMDMzg48++kh7/MTERKjxpa5du+b5zCA3'
  . 'U1NTmJ6eLvvzTMQAhBTmG7bcMznFwrRB/PYPjwEIKeoAhFkHAxAeAxCS7kHmzZs3q/KLjCMjI57PDHIbS+EwACFduHBB65cW'
  . '/aY1h+H1FIlSN27cCHW8QEuEbdu8a4KMxT0AGY0BIKMxAGQ0BoCMxgCQ0RgAMhoDQEZjAMhoDAAZjQEgozEAZDQGgIzGAJDR'
  . 'GAAyGgNARmMAyGgMABmNASCjMQBkNAaAjMYAkNEYADKaBaDyh9cQPZgWLQD8NQUy1bwFIPgxZ0Sr07wFYLbeVRDVyZwFgA+U'
  . 'JFNNWEqpM/WugqhOzlhCCAaAjCSEOGNJKYfrXQhRPRQKheMCQMy27WkAwT9BTrR6pB3H+aQFoADgr/WuhihKSqk/AZDLUyF+'
  . 'X89iiKJmWdYfgDtzgQqFwm8A3KprRUTRyUkpXwfuBGBubi4thHijvjURRea3mUwmAxTNBlVKvVK/eoiiI4T4n7v/XLzAtu1h'
  . 'ALsir4goOiccxxkEoICS+wGEED+pS0lEEVFK/Rh3Nn6gZA8AwLJt+ziAT0VaFVEEhBDD6XR6DwC5/FrpHWESwLdRlBCiVUIC'
  . '+A6KNn4AiJWOyuVyF5ubm7uFEDujqowoAv/lOM5/lr5Y2gIBAFpbW5OxWOwEgO6al0VUexeklLtmZ2ed0gWuN8XPzc2lLcs6'
  . 'CCBf89KIauu2EOIrbhs/4NICLctms5cTiUQWwGdrVhpRjSmlvus4ziGv5Z4BAIBsNvuPRCJhA/jXqldGVHv/kclkfug3wDcA'
  . 'AJDNZt+Mx+P9AB6vWllEtfdrx3G+iYAzmoEBAKByudxv4/F4HxgCejD82nGcr0HjmVc6AQCAQi6Xe725ublFCPHpymojqqmX'
  . 'Hcd5FpoPfNMNAAAgl8u9mUgk5gHsD/teohq7rZT6biaT+RFCXMh1vQ4QJJVKDUkpXwPQW877iarsQyHEl9Pp9N/DvrGsb/Fs'
  . 'NnulqanpF0KIDiHEAMoMElGFJIBXpJRPZzKZs+WsoOINN5lMflop9TIATp2gyAghhoUQ375+/fqRitZTrXps2/6iUuqHQoih'
  . 'Kq2TyM0ppdRPM5nML7H0QIeKVLt1Eclk8nNSym8KIb4IoLnK6ycz5QD8Tgjx3+l0+o/VXHHNevf29vb2O/OJDiilPgMgWavP'
  . 'olUpLYT4M4DfSylfX76Ht9qiOni12traBmKx2KBSaiuAPgA9ANYCaAXQBv5ajWkklp5MPgfgBoAPAJwRQowXCoXh2dnZkyiZ'
  . 'u18L/wSbYeukmQxQVwAAAABJRU5ErkJggg==';

function serve_asset(string $asset): void {
    $base = self_base();

    if ($asset === 'manifest') {
        header('Content-Type: application/manifest+json');
        echo json_encode([
            'name'             => 'whispr',
            'short_name'       => 'whispr',
            'description'      => 'temporary end-to-end encrypted chat',
            'start_url'        => $base . '?app',
            'display'          => 'standalone',
            'background_color' => '#111111',
            'theme_color'      => '#111111',
            'orientation'      => 'portrait',
            'icons' => [
                ['src' => $base . '?asset=icon', 'sizes' => 'any', 'type' => 'image/svg+xml', 'purpose' => 'any maskable'],
                ['src' => $base . '?asset=icon-png', 'sizes' => '192x192', 'type' => 'image/png', 'purpose' => 'any maskable'],
            ],
        ], JSON_UNESCAPED_SLASHES);
        exit;
    }

    if ($asset === 'sw') {
        header('Content-Type: text/javascript');
        // Ported verbatim from public/sw.js (icon paths adapted to this file's URL)
        $sw = <<<'SW'
self.addEventListener('install', e => e.waitUntil(self.skipWaiting()))
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()))

self.addEventListener('push', e => {
  const data = e.data?.json?.() ?? {}
  e.waitUntil((async () => {
    // Skip the notification if the room is already open and visible
    const url = data.url || '/'
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
    if (wins.some(w => w.visibilityState === 'visible' && w.url.includes(url))) return
    await self.registration.showNotification(data.title || 'whispr', {
      body: data.body || 'new message',
      icon: '__ICON__',
      badge: '__ICON__',
      tag: data.roomId || 'whispr',
      data: { url },
      silent: false,
    })
  })())
})

self.addEventListener('notificationclick', e => {
  e.notification.close()
  const url = e.notification.data?.url || '/'
  e.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
      for (const client of list) {
        if (client.url.includes(url) && 'focus' in client) return client.focus()
      }
      if (clients.openWindow) return clients.openWindow(url)
    })
  )
})
SW;
        echo str_replace('__ICON__', $base . '?asset=icon-png', $sw);
        exit;
    }

    if ($asset === 'icon-png') {
        header('Content-Type: image/png');
        echo base64_decode(ICON_PNG_B64);
        exit;
    }

    if ($asset === 'icon') {
        header('Content-Type: image/svg+xml');
        echo <<<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="90" fill="#111111"/>
  <text x="256" y="360" text-anchor="middle" font-family="'Courier New',monospace" font-size="290" fill="#cccccc" font-weight="400">w</text>
</svg>
SVG;
        exit;
    }

    http_response_code(404);
    exit;
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  SHARED PAGE CHROME + CLIENT-SIDE JS
 *  The crypto helpers below are transcribed VERBATIM from the original app —
 *  that is what guarantees byte-compatible encryption. Don't "improve" them.
 * ═══════════════════════════════════════════════════════════════════════════════ */

function page_head(): void {
    $base = self_base();
    header('Content-Type: text/html; charset=utf-8');
    echo '<!DOCTYPE html><html lang="en"><head>'
       . '<meta charset="utf-8">'
       . '<title>whispr</title>'
       . '<meta name="description" content="temporary end-to-end encrypted chat">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">'
       . '<meta name="theme-color" content="#111111">'
       . '<meta name="apple-mobile-web-app-capable" content="yes">'
       . '<meta name="apple-mobile-web-app-status-bar-style" content="black">'
       . '<meta name="apple-mobile-web-app-title" content="whispr">'
       . '<link rel="manifest" href="' . htmlspecialchars($base) . '?asset=manifest">'
       . '<link rel="apple-touch-icon" href="' . htmlspecialchars($base) . '?asset=icon-png">'
       . '</head><body style="margin:0;padding:0;background:#111;-webkit-text-size-adjust:100%">'
       . '<div id="root"></div>'
       . '<script>'
       . 'const BASE=' . json_encode($base) . ';'
       . 'const TTL_TEXT=' . json_encode(['msg' => ttl_human(MESSAGES_TTL), 'room' => ttl_human(ROOM_TTL)]) . ';'
       . 'const VAPID_PUBLIC_KEY=' . json_encode(vapid_keys()['pub'] ?? null) . ';'
       . '</script>'
       . '<script>' . shared_js() . '</script>';
}

function page_foot(string $pageJs): void {
    echo '<script>' . $pageJs . '</script></body></html>';
    exit;
}

function shared_js(): string {
    return <<<'JS'
'use strict';

// ── Tiny DOM helper ──────────────────────────────────────────────────────────
// Style objects are copied verbatim from the original JSX; like React, numeric
// values get 'px' unless the property is unitless.
const UNITLESS = new Set(['opacity','zIndex','lineHeight','flex','flexGrow','flexShrink','fontWeight','order','zoom'])
function applyStyle(el, st) {
  for (const k in st) {
    let v = st[k]
    if (typeof v === 'number' && !UNITLESS.has(k)) v = v + 'px'
    el.style[k] = v
  }
}
function h(tag, props, ...kids) {
  const el = document.createElement(tag)
  for (const k in (props || {})) {
    const v = props[k]
    if (v === undefined || v === null) continue
    if (k === 'style') applyStyle(el, v)
    else if (k.startsWith('on')) el[k.toLowerCase()] = v
    else if (k === 'ref') v(el)
    else if (k in el) el[k] = v
    else el.setAttribute(k, v)
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)))
  }
  return el
}

// ── URL helpers (query-string routing; the PIN always stays in the #hash) ───
const api = name => BASE + '?api=' + name
const roomUrl = id => BASE + '?room=' + encodeURIComponent(id)
const postJson = (name, body) => fetch(api(name), {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
})

// ── Default name IDs (ported from lib/names.js) ─────────────────────────────
const THEMES = {
  cosmic:    ['Nebula', 'Quasar', 'Pulsar', 'Comet', 'Eclipse', 'Zenith', 'Aether', 'Void', 'Flux', 'Nova', 'Orbit', 'Meteor'],
  cryptid:   ['Wraith', 'Specter', 'Phantom', 'Shade', 'Banshee', 'Revenant', 'Apparition', 'Poltergeist', 'Umbra'],
  'deep-sea': ['Abyssal', 'Kraken', 'Leviathan', 'Nautilus', 'Triton', 'Pelagic', 'Bathyal', 'Hadal', 'Benthic'],
  glitch:    ['Cipher', 'Daemon', 'Vector', 'Kernel', 'Null', 'Hex', 'Packet', 'Buffer', 'Stack', 'Pragma', 'Sigil'],
}
function simpleHash(str) {
  return str.split('').reduce((acc, c) => acc + c.charCodeAt(0), 0)
}
function deriveTheme(roomId) {
  const keys = Object.keys(THEMES)
  return keys[simpleHash(roomId) % keys.length]
}
function deriveName(senderTag, roomId) {
  const theme = THEMES[deriveTheme(roomId)]
  return theme[simpleHash(senderTag + roomId) % theme.length]
}

// ── Crypto helpers (verbatim from the original app — byte-compatible) ───────
async function generateKeyPair() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey'])
}

async function exportPublicKey(key) {
  const raw = await crypto.subtle.exportKey('raw', key)
  return btoa(String.fromCharCode(...new Uint8Array(raw)))
}

async function importPublicKey(b64) {
  const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0))
  return crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, true, [])
}

async function deriveSharedKey(privateKey, otherPublicKey) {
  return crypto.subtle.deriveKey(
    { name: 'ECDH', public: otherPublicKey },
    privateKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

// Derives a deterministic AES-GCM key from a PIN using PBKDF2
async function derivePinKey(pin) {
  const enc = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(pin), { name: 'PBKDF2' }, false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('whispr-salt-v1'), iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

// Derives the deterministic room ID from a PIN
async function pinToRoomId(pin) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('whispr-pin-v1:' + pin))
  return btoa(String.fromCharCode(...new Uint8Array(buf).slice(0, 12)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

async function encryptMessage(sharedKey, text, name, color, fileInfo = null) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const payload = (name || color || fileInfo)
    ? JSON.stringify({ v: 1, name, color, text, ...(fileInfo && { isFile: true, fileName: fileInfo.name, fileType: fileInfo.type }) })
    : text
  const encoded = new TextEncoder().encode(payload)
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, sharedKey, encoded)
  const ivB64 = btoa(String.fromCharCode(...iv))
  let binary = ''
  const bytes = new Uint8Array(cipher)
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  const dataB64 = btoa(binary)
  return { encryptedPayload: dataB64, iv: ivB64 }
}

async function decryptMessage(sharedKey, encryptedPayload, ivB64) {
  try {
    const iv = Uint8Array.from(atob(ivB64), c => c.charCodeAt(0))
    const data = Uint8Array.from(atob(encryptedPayload), c => c.charCodeAt(0))
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, sharedKey, data)
    return new TextDecoder().decode(plain)
  } catch {
    return '[decryption failed]'
  }
}

function parsePayload(plain) {
  if (!plain || plain === '[decryption failed]') return { text: plain, name: null, color: null, isFile: false, fileName: null, fileType: null }
  try {
    const obj = JSON.parse(plain)
    if (obj && obj.v === 1 && typeof obj.text === 'string') return {
      text: obj.text, name: obj.name || null, color: obj.color || null,
      isFile: !!obj.isFile, fileName: obj.fileName || null, fileType: obj.fileType || null,
    }
  } catch {}
  return { text: plain, name: null, color: null, isFile: false, fileName: null, fileType: null }
}

// Password hashing (SHA-256, hex)
async function hashPassword(pw) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pw))
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('')
}

function generatePassword(len = 8) {
  const chars = 'abcdefghijkmnpqrstuvwxyz23456789'
  return Array.from(crypto.getRandomValues(new Uint8Array(len)))
    .map(b => chars[b % chars.length]).join('')
}

function generateLinkPin(len = 14) {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
  return Array.from(crypto.getRandomValues(new Uint8Array(len)))
    .map(b => chars[b % chars.length]).join('')
}

// ── Key exchange via Redis as a relay (legacy ECDH rooms) ────────────────────
async function storeMyPublicKey(roomId, tag, pubKeyB64) {
  await postJson('exchange-key', { roomId, tag, pubKey: pubKeyB64 })
}

async function fetchKeys(roomId) {
  const r = await fetch(api('exchange-key') + '&roomId=' + encodeURIComponent(roomId))
  return r.json()
}

// ── Service worker (PWA) ─────────────────────────────────────────────────────
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register(BASE + '?asset=sw').catch(() => {})
}
JS;
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  PAGE: ?p — PIN-link gateway (port of app/p/page.js)
 *  Share links point here with the PIN in the #hash (never sent to the server).
 * ═══════════════════════════════════════════════════════════════════════════════ */

function page_p(): void {
    page_head();
    page_foot(<<<'JS'
const root = document.getElementById('root')
applyStyle(root, {
  minHeight: '100dvh', display: 'flex', alignItems: 'center',
  justifyContent: 'center', background: '#111', color: '#555',
  fontFamily: 'monospace', fontSize: 13,
})
root.textContent = 'joining...'

const pin = location.hash.slice(1).trim()
if (!pin) {
  location.replace(BASE)
} else {
  (async () => {
    const roomId = await pinToRoomId(pin)
    sessionStorage.setItem(`whispr:${roomId}:pin`, pin)
    await postJson('create-room', { pinRoomId: roomId })
    location.replace(roomUrl(roomId) + '#' + pin)
  })().catch(() => { root.textContent = 'something went wrong' })
}
JS);
}

/* ═══════════════════════════════════════════════════════════════════════════════
 *  PAGE: home (port of app/page.js)
 *  Create a PIN-link chat (optional password), join/create by manual PIN, or
 *  switch to the legacy ECDH 2-party mode.
 * ═══════════════════════════════════════════════════════════════════════════════ */

function page_home(): void {
    page_head();
    page_foot(<<<'JS'
const root = document.getElementById('root')

// ── Styles (verbatim from app/page.js) ───────────────────────────────────────
const stMain = {
  minHeight: '100dvh', display: 'flex', flexDirection: 'column',
  alignItems: 'center', justifyContent: 'center',
  background: '#111', color: '#ccc', fontFamily: 'monospace', padding: 24,
}
const stCard = {
  display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 16,
  width: '100%', maxWidth: 380,
}
const stH1 = { margin: 0, fontSize: 28, color: '#ddd', fontWeight: 400, letterSpacing: 2 }
const stSub = { margin: 0, fontSize: 10, color: '#444' }
const stCheckLabel = { display: 'flex', alignItems: 'center', fontSize: 13, color: '#777', cursor: 'pointer', userSelect: 'none' }
const stHint = { margin: '0 0 6px', fontSize: 11, color: '#555' }
const stPwRow = {
  display: 'flex', alignItems: 'center', gap: 10,
  background: '#1e1e1e', borderRadius: 10, padding: '9px 12px',
  justifyContent: 'space-between',
}
const stPwText = { fontSize: 13, color: '#aaa', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }
const stSmallBtn = {
  background: 'none', border: '1px solid #333', borderRadius: 6, padding: '4px 10px',
  color: '#666', fontFamily: 'monospace', fontSize: 11, cursor: 'pointer', flexShrink: 0,
}
const stBigBtn = {
  width: '100%', background: '#1e1e1e', border: 'none', borderRadius: 12,
  padding: '13px 0', color: '#999', fontFamily: 'monospace', fontSize: 14,
  cursor: 'pointer', letterSpacing: 1,
}
const stGhostBtn = {
  background: 'none', border: 'none', color: '#444', fontFamily: 'monospace',
  fontSize: 12, cursor: 'pointer', padding: 0, textAlign: 'left',
}
const stLegacyBtn = {
  background: 'none', border: 'none', color: '#2e2e2e', fontFamily: 'monospace',
  fontSize: 10, cursor: 'pointer', padding: 0, letterSpacing: 0.3, flexShrink: 0,
}
const stFooter = { position: 'fixed', bottom: 16, fontSize: 10, color: '#333' }
const stDivider = { width: '100%', height: 1, background: '#1e1e1e' }
const stPinInput = {
  width: '100%', background: '#1e1e1e', border: 'none', borderRadius: 12,
  padding: '13px 14px', color: '#ccc', fontFamily: 'monospace', fontSize: 14,
  outline: 'none', boxSizing: 'border-box', letterSpacing: 1,
}

// ── State (mirrors the React component's state) ──────────────────────────────
const S = {
  usePassword: false, password: '', creating: false, created: null,
  showLegacy: false, legacyUsePassword: false, legacyPassword: '', legacyCreating: false, legacyCreated: null,
  pin: '', pinError: '', joiningPin: false,
  installPrompt: null, showInstall: /iPhone|iPad|iPod|Android/i.test(navigator.userAgent), showIosHint: false,
  isNarrow: window.innerWidth < 640,
}
const refs = {}

window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); S.installPrompt = e })
window.addEventListener('resize', () => {
  const n = window.innerWidth < 640
  if (n !== S.isNarrow) { S.isNarrow = n; if (refs.sub) refs.sub.style.whiteSpace = n ? 'normal' : 'nowrap' }
})

async function copy(text, btn) {
  try { await navigator.clipboard.writeText(text) } catch {}
  btn.textContent = 'copied'
  setTimeout(() => { btn.textContent = 'copy' }, 1800)
}

async function handleInstall() {
  if (S.installPrompt) {
    S.installPrompt.prompt()
    const { outcome } = await S.installPrompt.userChoice
    if (outcome === 'accepted') S.installPrompt = null
  } else if (/iPhone|iPad|iPod/i.test(navigator.userAgent)) {
    S.showIosHint = true; render()
    setTimeout(() => { S.showIosHint = false; render() }, 3000)
  }
}

// ── Handlers: PIN-link ────────────────────────────────────────────────────────
function handleTogglePassword(e) {
  S.usePassword = e.target.checked
  if (e.target.checked && !S.password) S.password = generatePassword()
  render()
}

async function createChat() {
  S.creating = true; render()
  const linkPin = generateLinkPin()
  const roomId = await pinToRoomId(linkPin)
  let passwordHash = null
  if (S.usePassword && S.password) passwordHash = await hashPassword(S.password)
  await postJson('create-room', { pinRoomId: roomId, passwordHash })
  S.created = { shareUrl: location.origin + BASE + '?p#' + linkPin, password: S.usePassword ? S.password : null, roomId, linkPin }
  S.creating = false; render()
}

function openChat() {
  sessionStorage.setItem(`whispr:${S.created.roomId}:pin`, S.created.linkPin)
  location.href = roomUrl(S.created.roomId) + '#' + S.created.linkPin
}

function resetMain() { S.created = null; S.password = ''; S.usePassword = false; render() }

// ── Handlers: Legacy ──────────────────────────────────────────────────────────
function handleLegacyTogglePassword(e) {
  S.legacyUsePassword = e.target.checked
  if (e.target.checked && !S.legacyPassword) S.legacyPassword = generatePassword()
  render()
}

async function createLegacyRoom() {
  S.legacyCreating = true; render()
  let passwordHash = null
  if (S.legacyUsePassword && S.legacyPassword) passwordHash = await hashPassword(S.legacyPassword)
  const res = await postJson('create-room', { passwordHash })
  const { roomId } = await res.json()
  S.legacyCreated = { url: location.origin + roomUrl(roomId), password: S.legacyUsePassword ? S.legacyPassword : null }
  S.legacyCreating = false; render()
}

function closeLegacy() {
  S.showLegacy = false
  S.legacyCreated = null
  S.legacyPassword = ''
  S.legacyUsePassword = false
  render()
}

// ── Handlers: PIN ─────────────────────────────────────────────────────────────
function showPinError(msg) {
  S.pinError = msg
  if (refs.pinErr) { refs.pinErr.textContent = msg; refs.pinErr.style.display = msg ? '' : 'none' }
}

async function handlePinJoin() {
  const trimmed = (refs.pinInput ? refs.pinInput.value : S.pin).trim()
  if (trimmed.length < 4) { showPinError('min 4 characters'); return }
  if (!/^[a-zA-Z0-9]+$/.test(trimmed)) { showPinError('letters and numbers only'); return }
  S.joiningPin = true
  showPinError('')
  if (refs.joinBtn) { refs.joinBtn.disabled = true; refs.joinBtn.textContent = 'joining...' }
  const roomId = await pinToRoomId(trimmed)
  sessionStorage.setItem(`whispr:${roomId}:pin`, trimmed)
  await postJson('create-room', { pinRoomId: roomId })
  location.href = roomUrl(roomId)
}

// ── Render ────────────────────────────────────────────────────────────────────
function installBtnEl() {
  return h('div', { style: { position: 'fixed', bottom: 24, left: 20, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 5 } },
    S.showIosHint && h('div', { style: { background: '#1e1e1e', borderRadius: 8, padding: '6px 10px', fontSize: 10, color: '#888', fontFamily: 'monospace', whiteSpace: 'nowrap', marginBottom: 4 } },
      'tap ↑ share → add to home screen'),
    h('button', { onClick: handleInstall, style: {
      width: 44, height: 44, borderRadius: '50%', background: '#1e1e1e',
      border: '1px solid #2a2a2a', color: '#666', fontSize: 18, cursor: 'pointer',
      display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: 'monospace',
    } }, '↓'),
    h('span', { style: { fontSize: 9, color: '#3a3a3a', fontFamily: 'monospace', textAlign: 'center', lineHeight: 1.4 } },
      'download for\nnotifications')
  )
}

function pinSection(card) {
  const pinInput = h('input', {
    type: 'text', placeholder: 'create/join chat with pin', value: S.pin, maxLength: 20,
    autocomplete: 'off', spellcheck: false, style: stPinInput,
    onInput: e => {
      if (e.target.value.length > 20) e.target.value = e.target.value.slice(0, 20)
      S.pin = e.target.value
      showPinError('')
      if (refs.joinBtn) {
        refs.joinBtn.disabled = S.joiningPin || S.pin.length < 4
        refs.joinBtn.style.opacity = S.pin.length < 4 ? 0.4 : 1
      }
    },
    onKeyDown: e => { if (e.key === 'Enter') handlePinJoin() },
  })
  const pinErr = h('p', { style: { margin: '0', fontSize: 11, color: '#f66', display: S.pinError ? '' : 'none' } }, S.pinError || '')
  const joinBtn = h('button', {
    onClick: handlePinJoin, disabled: S.joiningPin || S.pin.length < 4,
    style: { ...stBigBtn, opacity: S.pin.length < 4 ? 0.4 : 1 },
  }, S.joiningPin ? 'joining...' : 'join with pin →')
  refs.pinInput = pinInput; refs.pinErr = pinErr; refs.joinBtn = joinBtn
  card.append(pinInput, pinErr, joinBtn)
}

function buildMain() {
  const main = h('main', { style: stMain })
  const card = h('div', { style: stCard })

  card.append(h('div', { style: { width: '100%' } },
    h('div', { style: { display: 'flex', alignItems: 'baseline', justifyContent: 'space-between' } },
      h('h1', { style: stH1 }, 'whispr'),
      h('button', { onClick: () => { S.showLegacy = true; render() }, style: stLegacyBtn }, 'legacy link chat →')),
    h('p', { style: { ...stSub, whiteSpace: S.isNarrow ? 'normal' : 'nowrap' }, ref: el => { refs.sub = el } },
      `messages wipe in ${TTL_TEXT.msg} · rooms last ${TTL_TEXT.room} · end-to-end encrypted · no logs · open source`)))

  if (!S.created) {
    card.append(h('label', { style: stCheckLabel },
      h('input', { type: 'checkbox', checked: S.usePassword, onChange: handleTogglePassword, style: { accentColor: '#444', marginRight: 8 } }),
      'password protect this chat'))
    if (S.usePassword) {
      card.append(h('div', { style: { width: '100%' } },
        h('p', { style: stHint }, 'share this password separately, before the link.'),
        h('div', { style: stPwRow },
          h('span', { style: stPwText }, S.password),
          h('button', { style: stSmallBtn, onClick: e => copy(S.password, e.target) }, 'copy'))))
    }
    card.append(h('button', { onClick: createChat, disabled: S.creating, style: stBigBtn }, S.creating ? 'creating...' : 'create chat link'))
  } else {
    const block = h('div', { style: { width: '100%', display: 'flex', flexDirection: 'column', gap: 14 } })
    if (S.created.password) {
      block.append(h('div', {},
        h('p', { style: stHint }, 'password'),
        h('div', { style: stPwRow },
          h('span', { style: stPwText }, S.created.password),
          h('button', { style: stSmallBtn, onClick: e => copy(S.created.password, e.target) }, 'copy'))))
    }
    block.append(h('div', {},
      h('p', { style: stHint }, 'share link · anyone with this opens the chat'),
      h('div', { style: stPwRow },
        h('span', { style: { ...stPwText, fontSize: 11, wordBreak: 'break-all' } }, S.created.shareUrl),
        h('button', { style: stSmallBtn, onClick: e => copy(S.created.shareUrl, e.target) }, 'copy'))))
    block.append(h('button', { onClick: openChat, style: stBigBtn }, 'open chat →'))
    block.append(h('button', { onClick: resetMain, style: stGhostBtn }, 'create another'))
    card.append(block)
  }

  card.append(h('div', { style: stDivider }))
  pinSection(card)

  main.append(card, h('p', { style: stFooter }, 'messages are encrypted in your browser · the server never sees them'))
  if (S.showInstall) main.append(installBtnEl())
  return main
}

function buildLegacy() {
  const main = h('main', { style: stMain })
  const card = h('div', { style: stCard })

  card.append(h('div', { style: { display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', width: '100%' } },
    h('div', {},
      h('h1', { style: stH1 }, 'whispr'),
      h('p', { style: stSub }, 'legacy · 2-party · ecdh encrypted')),
    h('button', { onClick: closeLegacy, style: stGhostBtn }, '← back')))

  if (!S.legacyCreated) {
    card.append(h('label', { style: stCheckLabel },
      h('input', { type: 'checkbox', checked: S.legacyUsePassword, onChange: handleLegacyTogglePassword, style: { accentColor: '#444', marginRight: 8 } }),
      'password protect this chat'))
    if (S.legacyUsePassword) {
      card.append(h('div', { style: { width: '100%' } },
        h('p', { style: stHint }, 'share this password separately, before the link.'),
        h('div', { style: stPwRow },
          h('span', { style: stPwText }, S.legacyPassword),
          h('button', { style: stSmallBtn, onClick: e => copy(S.legacyPassword, e.target) }, 'copy'))))
    }
    card.append(h('button', { onClick: createLegacyRoom, disabled: S.legacyCreating, style: stBigBtn }, S.legacyCreating ? 'creating...' : 'create link'))
  } else {
    const block = h('div', { style: { width: '100%', display: 'flex', flexDirection: 'column', gap: 14 } })
    if (S.legacyCreated.password) {
      block.append(h('div', {},
        h('p', { style: stHint }, 'password'),
        h('div', { style: stPwRow },
          h('span', { style: stPwText }, S.legacyCreated.password),
          h('button', { style: stSmallBtn, onClick: e => copy(S.legacyCreated.password, e.target) }, 'copy'))))
    }
    block.append(h('div', {},
      h('p', { style: stHint }, `chat link · active for ${TTL_TEXT.room} · messages wipe after ${TTL_TEXT.msg}`),
      h('div', { style: stPwRow },
        h('span', { style: { ...stPwText, fontSize: 11, wordBreak: 'break-all' } }, S.legacyCreated.url),
        h('button', { style: stSmallBtn, onClick: e => copy(S.legacyCreated.url, e.target) }, 'copy'))))
    block.append(h('button', { onClick: () => { location.href = S.legacyCreated.url }, style: stBigBtn }, 'open chat →'))
    block.append(h('button', { onClick: () => { S.legacyCreated = null; S.legacyPassword = ''; S.legacyUsePassword = false; render() }, style: stGhostBtn }, 'create another'))
    card.append(block)
  }

  main.append(card, h('p', { style: stFooter }, 'messages are encrypted in your browser · the server never sees them'))
  if (S.showInstall) main.append(installBtnEl())
  return main
}

function render() {
  root.innerHTML = ''
  root.append(S.showLegacy ? buildLegacy() : buildMain())
}

render()
JS);
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  PAGE: ?app — chat list / PWA home screen (port of app/app/page.js)
 * ═══════════════════════════════════════════════════════════════════════════════ */

function page_app(): void {
    page_head();
    page_foot(<<<'JS'
const root = document.getElementById('root')

// ── Styles (verbatim from app/app/page.js) ───────────────────────────────────
const stContainer = { minHeight: '100dvh', display: 'flex', flexDirection: 'column', background: '#111', color: '#ccc', fontFamily: 'monospace' }
const stHeader = { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '18px 20px 14px', borderBottom: '1px solid #1a1a1a', position: 'sticky', top: 0, background: '#111', zIndex: 10 }
const stLogo = { fontSize: 20, fontWeight: 400, letterSpacing: 3, cursor: 'default', userSelect: 'none', WebkitUserSelect: 'none' }
const stHeaderBtn = { background: 'none', border: 'none', color: '#555', fontFamily: 'monospace', fontSize: 22, cursor: 'pointer', padding: '0 0 0 8px', lineHeight: 1 }
const stPanel = { padding: '12px 16px 14px', borderBottom: '1px solid #1a1a1a', display: 'flex', flexDirection: 'column', gap: 0 }
const stPanelRow = { display: 'flex', alignItems: 'center', gap: 6 }
const stPanelInput = { flex: 1, background: '#1a1a1a', border: 'none', borderRadius: 10, padding: '9px 12px', color: '#ccc', fontFamily: 'monospace', fontSize: 14, outline: 'none', minWidth: 0, letterSpacing: 1 }
const stPanelBtn = { background: 'none', border: 'none', color: '#555', fontFamily: 'monospace', fontSize: 18, cursor: 'pointer', padding: '6px 4px', lineHeight: 1, flexShrink: 0 }
const stDropdown = { position: 'absolute', right: 0, top: 'calc(100% + 6px)', background: '#1a1a1a', borderRadius: 10, padding: '6px 0', minWidth: 230, zIndex: 100, boxShadow: '0 4px 20px rgba(0,0,0,0.5)' }
const stDropdownCheck = { display: 'flex', alignItems: 'center', padding: '9px 14px', fontSize: 12, color: '#888', cursor: 'pointer', userSelect: 'none', WebkitUserSelect: 'none' }
const stDropdownDivider = { height: 1, background: '#252525', margin: '4px 0' }
const stDropdownBtn = { display: 'block', width: '100%', background: 'none', border: 'none', padding: '9px 14px', color: '#777', fontFamily: 'monospace', fontSize: 12, cursor: 'pointer', textAlign: 'left' }
const stPwRow = { display: 'flex', alignItems: 'center', gap: 10, background: '#1a1a1a', borderRadius: 10, padding: '8px 12px', justifyContent: 'space-between', marginTop: 8 }
const stPwText = { fontSize: 13, color: '#888', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }
const stSmallBtn = { background: 'none', border: '1px solid #2e2e2e', borderRadius: 6, padding: '3px 9px', color: '#555', fontFamily: 'monospace', fontSize: 11, cursor: 'pointer', flexShrink: 0 }
const stOpenBtn = { width: '100%', background: '#1a1a1a', border: 'none', borderRadius: 10, padding: '11px 0', color: '#888', fontFamily: 'monospace', fontSize: 13, cursor: 'pointer', letterSpacing: 1 }
const stChatList = { flex: 1, overflowY: 'auto' }
const stEmpty = { display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 8, height: '40vh' }
const stChatItem = { padding: '14px 20px', borderBottom: '1px solid #161616', cursor: 'pointer', display: 'flex', flexDirection: 'column', gap: 4 }
const stChatItemTop = { display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }
const stChatName = { fontSize: 14, color: '#ccc', letterSpacing: 0.5 }
const stChatTime = { fontSize: 10, color: '#3a3a3a', flexShrink: 0, marginLeft: 8 }
const stChatPreview = { fontSize: 12, color: '#444', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }

// ── Chat list helpers (verbatim) ──────────────────────────────────────────────
function getChats() {
  try { return JSON.parse(localStorage.getItem('whispr:chats') || '[]') } catch { return [] }
}
function upsertChat(entry) {
  try {
    const chats = getChats()
    const idx = chats.findIndex(c => c.roomId === entry.roomId)
    if (idx >= 0) chats[idx] = { ...chats[idx], ...entry }
    else chats.unshift(entry)
    chats.sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0))
    localStorage.setItem('whispr:chats', JSON.stringify(chats))
    return chats
  } catch { return [] }
}
function getChatName(chat) {
  if (chat.type === 'ecdh') return 'link chat'
  if (chat.type === 'pin') return chat.pin || 'pin chat'
  return chat.pin ? chat.pin.slice(0, 10) : 'chat'
}
function formatTime(ts) {
  if (!ts) return ''
  const d = new Date(ts), now = new Date()
  if (d.toDateString() === now.toDateString())
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  const yesterday = new Date(now); yesterday.setDate(now.getDate() - 1)
  if (d.toDateString() === yesterday.toDateString()) return 'yesterday'
  return d.toLocaleDateString([], { month: 'numeric', day: 'numeric' })
}

// ── State ─────────────────────────────────────────────────────────────────────
const S = {
  chats: getChats(), panelOpen: false, dropdownOpen: false,
  pin: '', pinError: '', joining: false, creating: false,
  passwordProtect: false, password: '', created: null, logoCopied: false,
}
const refs = {}

// ── Logo long press → copy this app's URL ─────────────────────────────────────
let longPressTimer = null
function startLongPress() {
  longPressTimer = setTimeout(async () => {
    try { await navigator.clipboard.writeText(location.origin + BASE) } catch {}
    S.logoCopied = true; render()
    setTimeout(() => { S.logoCopied = false; render() }, 1500)
  }, 600)
}
function clearLongPress() { clearTimeout(longPressTimer) }

// Close dropdown on outside click
function outsideDropdown(e) {
  if (!S.dropdownOpen) return
  if (refs.dropdown && !refs.dropdown.contains(e.target)) { S.dropdownOpen = false; render() }
}
document.addEventListener('mousedown', outsideDropdown)
document.addEventListener('touchstart', outsideDropdown)

// ── Handlers ──────────────────────────────────────────────────────────────────
function togglePanel() { S.panelOpen = !S.panelOpen; S.dropdownOpen = false; S.created = null; S.pinError = ''; render() }

function togglePasswordProtect() {
  S.passwordProtect = !S.passwordProtect
  if (S.passwordProtect && !S.password) S.password = generatePassword()
  S.dropdownOpen = false
  render()
}

async function copyText(text, btn) {
  try { await navigator.clipboard.writeText(text) } catch {}
  btn.textContent = 'copied'
  setTimeout(() => { btn.textContent = 'copy' }, 1800)
}

function showPinError(msg) {
  S.pinError = msg
  if (refs.pinErr) { refs.pinErr.textContent = msg; refs.pinErr.style.display = msg ? '' : 'none' }
}

// Join with PIN (→)
async function handlePinJoin() {
  const trimmed = (refs.pinInput ? refs.pinInput.value : S.pin).trim()
  if (trimmed.length < 4) { showPinError('min 4 characters'); return }
  if (!/^[a-zA-Z0-9]+$/.test(trimmed)) { showPinError('letters and numbers only'); return }
  S.joining = true
  showPinError('')
  const roomId = await pinToRoomId(trimmed)
  sessionStorage.setItem(`whispr:${roomId}:pin`, trimmed)
  let passwordHash = null
  if (S.passwordProtect && S.password) passwordHash = await hashPassword(S.password)
  await postJson('create-room', { pinRoomId: roomId, passwordHash })
  S.chats = upsertChat({ roomId, type: 'pin', pin: trimmed, lastMessage: '', lastTs: Date.now() })
  location.href = roomUrl(roomId)
}

// Create PIN-link chat (⊕)
async function handleCreateLinkChat() {
  S.creating = true; S.created = null; render()
  const linkPin = generateLinkPin()
  const roomId = await pinToRoomId(linkPin)
  let passwordHash = null
  if (S.passwordProtect && S.password) passwordHash = await hashPassword(S.password)
  await postJson('create-room', { pinRoomId: roomId, passwordHash })
  const shareUrl = location.origin + BASE + '?p#' + linkPin
  S.chats = upsertChat({ roomId, type: 'pin-link', pin: linkPin, shareUrl, lastMessage: '', lastTs: Date.now() })
  S.created = { shareUrl, roomId, linkPin, type: 'pin-link' }
  S.creating = false; render()
}

// Create legacy ECDH chat
async function handleCreateLegacy(withPassword = false) {
  S.dropdownOpen = false; S.creating = true; S.created = null; render()
  let passwordHash = null, pw = null
  if (withPassword) { pw = generatePassword(); passwordHash = await hashPassword(pw) }
  const res = await postJson('create-room', { passwordHash })
  const { roomId } = await res.json()
  const shareUrl = location.origin + roomUrl(roomId)
  S.chats = upsertChat({ roomId, type: 'ecdh', pin: null, shareUrl, lastMessage: '', lastTs: Date.now() })
  S.created = { shareUrl, roomId, linkPin: null, type: 'ecdh', password: pw }
  S.creating = false; render()
}

// Open created chat
function openCreated() {
  if (!S.created) return
  if (S.created.linkPin) {
    sessionStorage.setItem(`whispr:${S.created.roomId}:pin`, S.created.linkPin)
    location.href = roomUrl(S.created.roomId) + '#' + S.created.linkPin
  } else {
    location.href = roomUrl(S.created.roomId)
  }
}

// Open chat from list
function openChat(chat) {
  if (chat.pin) sessionStorage.setItem(`whispr:${chat.roomId}:pin`, chat.pin)
  location.href = (chat.type === 'pin-link' && chat.pin)
    ? roomUrl(chat.roomId) + '#' + chat.pin
    : roomUrl(chat.roomId)
}

// ── Render ────────────────────────────────────────────────────────────────────
function buildPanel() {
  const panel = h('div', { style: stPanel })

  const pinInput = h('input', {
    type: 'text', placeholder: 'pin', value: S.pin,
    autocomplete: 'off', spellcheck: false, style: stPanelInput,
    onInput: e => {
      const v = e.target.value.replace(/[^a-zA-Z0-9]/g, '').slice(0, 20)
      if (e.target.value !== v) e.target.value = v
      S.pin = v
      showPinError('')
      if (refs.joinBtn) refs.joinBtn.disabled = S.joining || v.length < 4
    },
    onKeyDown: e => { if (e.key === 'Enter') handlePinJoin() },
  })
  refs.pinInput = pinInput

  const joinBtn = h('button', { onClick: handlePinJoin, disabled: S.joining || S.pin.length < 4, style: stPanelBtn, title: 'join with pin' }, '→')
  refs.joinBtn = joinBtn

  const dropdownWrap = h('div', { style: { position: 'relative' }, ref: el => { refs.dropdown = el } },
    h('button', { onClick: () => { S.dropdownOpen = !S.dropdownOpen; render() }, style: stPanelBtn }, '⋯'),
    S.dropdownOpen && h('div', { style: stDropdown },
      h('label', { style: stDropdownCheck },
        h('input', { type: 'checkbox', checked: S.passwordProtect, onChange: togglePasswordProtect, style: { accentColor: '#444', marginRight: 8, flexShrink: 0 } }),
        'password protect this PIN chat'),
      h('div', { style: stDropdownDivider }),
      h('button', { onClick: () => handleCreateLegacy(false), style: stDropdownBtn }, 'create legacy chat'),
      h('button', { onClick: () => handleCreateLegacy(true), style: stDropdownBtn }, 'create legacy chat with password')))

  panel.append(h('div', { style: stPanelRow },
    pinInput,
    joinBtn,
    h('button', { onClick: handleCreateLinkChat, disabled: S.creating, style: stPanelBtn, title: 'create chat link' }, S.creating ? '…' : '⊕'),
    dropdownWrap))

  if (S.passwordProtect && S.password) {
    panel.append(h('div', { style: stPwRow },
      h('span', { style: stPwText }, S.password),
      h('button', { onClick: e => copyText(S.password, e.target), style: stSmallBtn }, 'copy')))
  }

  const pinErr = h('p', { style: { margin: '4px 0 0', fontSize: 11, color: '#f66', fontFamily: 'monospace', display: S.pinError ? '' : 'none' } }, S.pinError || '')
  refs.pinErr = pinErr
  panel.append(pinErr)

  if (S.created) {
    const block = h('div', { style: { marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 } })
    if (S.created.password) {
      block.append(h('div', { style: stPwRow }, h('span', { style: { ...stPwText, fontSize: 11 } }, 'pw: ' + S.created.password)))
    }
    block.append(h('div', { style: stPwRow },
      h('span', { style: { ...stPwText, fontSize: 11, wordBreak: 'break-all' } }, S.created.shareUrl),
      h('button', { onClick: e => copyText(S.created.shareUrl, e.target), style: stSmallBtn }, 'copy')))
    block.append(h('button', { onClick: openCreated, style: stOpenBtn }, 'open chat →'))
    panel.append(block)
  }

  return panel
}

function buildChatList() {
  const list = h('div', { style: stChatList })
  if (S.chats.length === 0) {
    list.append(h('div', { style: stEmpty },
      h('span', { style: { color: '#333', fontSize: 13 } }, 'no chats yet'),
      h('span', { style: { color: '#272727', fontSize: 11 } }, 'tap + to start one')))
  } else {
    for (const chat of S.chats) {
      list.append(h('div', { style: stChatItem, onClick: () => openChat(chat) },
        h('div', { style: stChatItemTop },
          h('span', { style: stChatName }, getChatName(chat)),
          h('span', { style: stChatTime }, formatTime(chat.lastTs))),
        h('span', { style: stChatPreview },
          chat.lastMessage || (chat.type === 'ecdh' ? '2-party · ecdh' : chat.type === 'pin-link' ? 'link chat' : 'pin chat'))))
    }
  }
  return list
}

function render() {
  root.innerHTML = ''
  const container = h('div', { style: stContainer })
  container.append(h('div', { style: stHeader },
    h('span', {
      style: { ...stLogo, color: S.logoCopied ? '#555' : '#ddd' },
      onMouseDown: startLongPress, onMouseUp: clearLongPress, onMouseLeave: clearLongPress,
      onTouchStart: startLongPress, onTouchEnd: clearLongPress,
      title: 'hold to copy link',
    }, S.logoCopied ? 'copied!' : 'whispr'),
    h('button', { onClick: togglePanel, style: stHeaderBtn }, S.panelOpen ? '×' : '+')))
  if (S.panelOpen) container.append(buildPanel())
  container.append(buildChatList())
  root.append(container)
}

render()
JS);
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  PAGE: ?room=ID — the chat room (port of app/room/[id]/page.js, the big one)
 *  Phases: loading | pin | password | waiting | chatting | expired
 * ═══════════════════════════════════════════════════════════════════════════════ */

function page_room(string $roomId): void {
    page_head();
    echo '<script>const ROOM_ID=' . json_encode($roomId) . ';</script>';
    page_foot(<<<'JS'
const root = document.getElementById('root')

// ── Styles (verbatim from app/room/[id]/page.js) ─────────────────────────────
const outerStyle = {
  display: 'flex', flexDirection: 'column', height: '100dvh',
  background: '#111', color: '#ccc', fontFamily: 'monospace',
}
const msgsStyle = {
  flex: 1, overflowY: 'auto', padding: '20px 16px 8px',
  display: 'flex', flexDirection: 'column',
}
const bubbleStyle = {
  padding: '8px 12px', borderRadius: 14, wordBreak: 'break-word',
}
// Muted preset swatches matching the app's dark/desaturated look — '#ccc' text stays legible on all of them
const THEME_COLORS = [
  '#2a2a2a', // default charcoal
  '#4a4030', // muted tan
  '#4a2f33', // muted red
  '#324a35', // muted green
  '#2f3a4a', // muted blue
  '#3d2f4a', // muted purple
  '#4a2f42', // muted pink
]
const inputBarStyle = {
  display: 'flex', alignItems: 'flex-end', gap: 8,
  padding: '10px 12px 18px',
  background: '#111',
  borderTop: '1px solid #1e1e1e',
}
const textareaStyle = {
  flex: 1, background: '#1e1e1e', border: 'none', borderRadius: 12,
  padding: '10px 14px', color: '#ccc', fontFamily: 'monospace', fontSize: 14,
  resize: 'none', outline: 'none', lineHeight: 1.5,
  maxHeight: 120, overflowY: 'auto',
}
const iconBtnStyle = {
  background: 'none', border: 'none', color: '#555', cursor: 'pointer',
  fontSize: 20, padding: '6px', lineHeight: 1, flexShrink: 0,
  transition: 'color 0.15s',
}
const inputStyle = {
  background: '#1e1e1e', border: 'none', borderRadius: 10,
  padding: '10px 14px', color: '#ccc', fontFamily: 'monospace',
  fontSize: 14, outline: 'none', width: '100%', boxSizing: 'border-box',
}
const btnStyle = {
  background: '#1e1e1e', border: 'none', borderRadius: 10,
  padding: '10px 14px', color: '#888', fontFamily: 'monospace',
  fontSize: 13, cursor: 'pointer', width: '100%',
}
const privatePaneStyle = {
  display: 'flex', flexDirection: 'column', flexShrink: 0,
  background: '#141414', borderTop: '1px solid #2a2a2a',
}
const privateHandleStyle = {
  display: 'flex', justifyContent: 'center', alignItems: 'center',
  padding: '6px 0', cursor: 'ns-resize', touchAction: 'none', flexShrink: 0,
}
const privateHeaderStyle = {
  display: 'flex', justifyContent: 'space-between', alignItems: 'center',
  padding: '0 14px 6px', flexShrink: 0,
}
const privateIconBtn = {
  background: 'none', border: 'none', color: '#777', cursor: 'pointer',
  fontSize: 14, padding: '2px 8px', lineHeight: 1,
}
const privateMsgsStyle = {
  flex: 1, overflowY: 'auto', padding: '4px 14px 8px',
  display: 'flex', flexDirection: 'column',
}
const privateInputBarStyle = {
  display: 'flex', alignItems: 'flex-end', gap: 8,
  padding: '8px 12px 12px', borderTop: '1px solid #1e1e1e', flexShrink: 0,
}
const privatePillStyle = {
  margin: '0 12px 10px', alignSelf: 'center',
  background: '#1e1e1e', border: '1px solid #2a2a2a', borderRadius: 20,
  color: '#aaa', fontFamily: 'monospace', fontSize: 12,
  padding: '8px 16px', cursor: 'pointer',
}
const privateActionBtnStyle = {
  marginTop: 4, alignSelf: 'flex-start',
  background: '#1e1e1e', border: '1px solid #2a2a2a', borderRadius: 8,
  color: '#aaa', fontFamily: 'monospace', fontSize: 11,
  padding: '4px 10px', cursor: 'pointer',
}

// ── Tiny styled helpers (ports of Screen / Dim / BackLink) ───────────────────
function Screen(...kids) {
  return h('div', { style: { minHeight: '100dvh', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: 24, gap: 12, background: '#111', color: '#ccc', fontFamily: 'monospace' } }, ...kids)
}
function Dim(style, ...kids) {
  return h('span', { style: { color: '#666', fontSize: 13, fontFamily: 'monospace', ...style } }, ...kids)
}
function BackLink(onClick, text) {
  return h('button', { onClick, style: { background: 'none', border: 'none', color: '#555', cursor: 'pointer', fontSize: 13, fontFamily: 'monospace', marginTop: 8 } }, text)
}

// ── Inline SVG icons (monochrome, no emojis) ──────────────────────────────────
const BELL_SVG = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>'
const LOCK_SVG = '<svg width="__S__" height="__S__" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'
function lockIcon(size = 11) {
  const s = h('span', { style: { display: 'inline-flex', flexShrink: 0 } })
  s.innerHTML = LOCK_SVG.replace(/__S__/g, size)
  return s
}

// ── State (mirrors the React component's state) ───────────────────────────────
const S = {
  phase: 'loading', // loading | pin | password | waiting | chatting | expired
  myTag: null, messages: [], sharedKey: null, lastSeen: 0,
  decryptedCache: {}, status: '', roomType: null, // 'pin' | 'ecdh'
  isApp: false, displayName: null, nameMap: {}, editingName: false, nameInput: '',
  bubbleColor: null, // own bubble color; null = use default '#2a2a2a'
  colorMap: {},      // senderTag -> color, for the other parties
  pickingColor: false, colorInput: '',
  privateMsgs: [], privateCache: {}, lastSeenPrivate: 0,
  activePrivate: null, privateMinimized: false, privateHeight: 280, privateMenuFor: null,
  notifState: 'unsupported', // unsupported | idle | granted | denied
}
const keyPairRef = { current: null }
let dirtyMessages = false // a poll re-render was skipped while editing name / picking color
const els = {} // persistent chat-layout nodes (so the 1.5s poll never steals input focus)

// ── Init: check room, handle PIN or ECDH setup ────────────────────────────────
async function init(skipPasswordCheck = false) {
  // If a PIN-link URL was shared directly (?room=id#pin), sync the hash into sessionStorage
  const hashPin = location.hash.slice(1)
  if (hashPin && !sessionStorage.getItem(`whispr:${ROOM_ID}:pin`)) {
    sessionStorage.setItem(`whispr:${ROOM_ID}:pin`, hashPin)
  }

  // 1. Check room exists
  const infoRes = await fetch(api('room-info') + '&roomId=' + encodeURIComponent(ROOM_ID))
  const info = await infoRes.json()
  if (!info.exists) { setPhase('expired'); return }

  // 2. PIN room — derive key from PIN, skip ECDH entirely
  if (info.isPinRoom) {
    S.roomType = 'pin'
    const pin = sessionStorage.getItem(`whispr:${ROOM_ID}:pin`)
    if (!pin) { setPhase('pin'); return }

    if (info.hasPassword && !skipPasswordCheck) { setPhase('password'); return }

    // Verify the PIN matches this room (client-side check, no server round-trip)
    const expectedId = await pinToRoomId(pin)
    if (expectedId !== ROOM_ID) {
      sessionStorage.removeItem(`whispr:${ROOM_ID}:pin`)
      S.pinError = 'wrong pin'
      setPhase('pin')
      return
    }

    S.sharedKey = await derivePinKey(pin)

    // Assign a random per-session tag so we can distinguish our own messages
    let tag = sessionStorage.getItem(`whispr:${ROOM_ID}:tag`)
    if (!tag) {
      tag = Array.from(crypto.getRandomValues(new Uint8Array(4)), b => b.toString(16).padStart(2, '0')).join('')
      sessionStorage.setItem(`whispr:${ROOM_ID}:tag`, tag)
    }
    S.myTag = tag
    setPhase('chatting')
    return
  }

  S.roomType = 'ecdh'

  // 3. Password check (regular rooms)
  if (info.hasPassword && !skipPasswordCheck) { setPhase('password'); return }

  // 4. Assign tag A or B (regular 2-party ECDH rooms)
  const keysRes = await fetchKeys(ROOM_ID)
  let tag
  if (!keysRes.A) tag = 'A'
  else if (!keysRes.B) tag = 'B'
  else {
    const stored = sessionStorage.getItem(`whispr:${ROOM_ID}:tag`)
    if (stored === 'A' || stored === 'B') tag = stored
    else { S.status = 'Chat is full (2 participants max)'; setPhase('expired'); return }
  }
  S.myTag = tag
  sessionStorage.setItem(`whispr:${ROOM_ID}:tag`, tag)

  // 5. Generate or restore key pair
  let kp = keyPairRef.current
  if (!kp) {
    const stored = sessionStorage.getItem(`whispr:${ROOM_ID}:keypair`)
    if (stored) {
      const { pub, priv } = JSON.parse(stored)
      const pubKey = await crypto.subtle.importKey('raw', Uint8Array.from(atob(pub), c => c.charCodeAt(0)), { name: 'ECDH', namedCurve: 'P-256' }, true, [])
      const privKey = await crypto.subtle.importKey('pkcs8', Uint8Array.from(atob(priv), c => c.charCodeAt(0)), { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey'])
      kp = { publicKey: pubKey, privateKey: privKey }
    } else {
      kp = await generateKeyPair()
      const pubRaw = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))))
      const privRaw = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey))))
      sessionStorage.setItem(`whispr:${ROOM_ID}:keypair`, JSON.stringify({ pub: pubRaw, priv: privRaw }))
    }
    keyPairRef.current = kp
  }
  const myPubB64 = await exportPublicKey(kp.publicKey)
  await storeMyPublicKey(ROOM_ID, tag, myPubB64)

  // 6. Try to find other party's key
  const otherTag = tag === 'A' ? 'B' : 'A'
  const keys2 = await fetchKeys(ROOM_ID)
  if (keys2[otherTag]) {
    const otherPub = await importPublicKey(keys2[otherTag])
    S.sharedKey = await deriveSharedKey(kp.privateKey, otherPub)
    setPhase('chatting')
  } else {
    setPhase('waiting')
  }
}

function setPhase(p) {
  S.phase = p
  if (p === 'chatting') onEnterChatting()
  renderPhase()
}

// Port of the displayName/bubbleColor + chat-list-save effects
function onEnterChatting() {
  const stored = sessionStorage.getItem(`whispr:${ROOM_ID}:displayName`)
  const name = stored || deriveName(S.myTag, ROOM_ID)
  if (!stored) sessionStorage.setItem(`whispr:${ROOM_ID}:displayName`, name)
  S.displayName = name

  const storedColor = sessionStorage.getItem(`whispr:${ROOM_ID}:bubbleColor`)
  if (storedColor) S.bubbleColor = storedColor

  // Save this room to the chat list in localStorage
  const pin = sessionStorage.getItem(`whispr:${ROOM_ID}:pin`)
  const hashPin = location.hash.slice(1)
  const type = S.roomType === 'ecdh' ? 'ecdh' : (hashPin ? 'pin-link' : 'pin')
  const entry = { roomId: ROOM_ID, type, pin: pin || null, lastMessage: '', lastTs: Date.now() }
  if (hashPin) entry.shareUrl = location.origin + BASE + '?p#' + hashPin
  try {
    const chats = JSON.parse(localStorage.getItem('whispr:chats') || '[]')
    const idx = chats.findIndex(c => c.roomId === ROOM_ID)
    if (idx >= 0) chats[idx] = { ...chats[idx], ...entry, lastMessage: chats[idx].lastMessage || '' }
    else chats.unshift(entry)
    chats.sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0))
    localStorage.setItem('whispr:chats', JSON.stringify(chats))
  } catch {}

  // Once permission is granted, keep this room subscribed for pushes
  if (S.notifState === 'granted' && S.myTag) subscribeToPush().catch(() => {})
}

// Update lastMessage in the chat list when a new message is decrypted
function updateChatListLastMessage() {
  if (S.phase !== 'chatting' || !S.messages.length) return
  const last = S.messages[S.messages.length - 1]
  const plain = S.decryptedCache[last && last.id]
  if (!plain) return
  const { text: plainText } = parsePayload(plain)
  const snippet = plainText.startsWith('data:') ? 'attachment' : plainText.slice(0, 80)
  try {
    const chats = JSON.parse(localStorage.getItem('whispr:chats') || '[]')
    const idx = chats.findIndex(c => c.roomId === ROOM_ID)
    if (idx >= 0) {
      chats[idx].lastMessage = snippet
      chats[idx].lastTs = last.ts
      chats.sort((a, b) => (b.lastTs || 0) - (a.lastTs || 0))
      localStorage.setItem('whispr:chats', JSON.stringify(chats))
    }
  } catch {}
}

// ── Poll for keys + messages (every 1.5 s, like the original) ─────────────────
setInterval(async () => {
  if (S.phase === 'expired' || S.phase === 'loading' || S.phase === 'password' || S.phase === 'pin') return

  // If still waiting for other party (regular rooms only)
  if (S.phase === 'waiting' && S.myTag) {
    const otherTag = S.myTag === 'A' ? 'B' : 'A'
    const keys = await fetchKeys(ROOM_ID)
    if (keys[otherTag]) {
      const otherPub = await importPublicKey(keys[otherTag])
      S.sharedKey = await deriveSharedKey(keyPairRef.current.privateKey, otherPub)
      setPhase('chatting')
    }
    return
  }

  // Fetch new messages
  if (S.phase === 'chatting' && S.sharedKey) {
    const r = await fetch(api('get-messages') + '&roomId=' + encodeURIComponent(ROOM_ID) + '&since=' + S.lastSeen)
    const data = await r.json()
    if (!data.exists) { setPhase('expired'); return }
    if (data.messages.length > 0) {
      const ids = new Set(S.messages.map(m => m.id))
      const newOnes = data.messages.filter(m => !ids.has(m.id))
      if (newOnes.length) S.messages = [...S.messages, ...newOnes]
      S.lastSeen = data.messages[data.messages.length - 1].ts
      renderMessages(true)
      decryptNewMessages()
    }

    // Fetch new privates addressed to me (server only returns ones I'm a member of)
    const wr = await fetch(api('get-private-messages') + '&roomId=' + encodeURIComponent(ROOM_ID) + '&tag=' + encodeURIComponent(S.myTag) + '&since=' + S.lastSeenPrivate)
    const wdata = await wr.json()
    if (wdata.exists && wdata.messages.length > 0) {
      const ids = new Set(S.privateMsgs.map(m => m.id))
      const newOnes = wdata.messages.filter(m => !ids.has(m.id))
      if (newOnes.length) S.privateMsgs = [...S.privateMsgs, ...newOnes]
      S.lastSeenPrivate = wdata.messages[wdata.messages.length - 1].ts
      // Auto-open the pane when a private arrives from someone (only if none open yet)
      const fromOther = wdata.messages.find(m => m.senderTag !== S.myTag)
      if (fromOther && !S.activePrivate) { S.activePrivate = fromOther.senderTag; renderPrivate() }
      renderPrivateThread()
      decryptNewPrivates()
    }
  }
}, 1500)

// ── Decrypt messages as they arrive ───────────────────────────────────────────
async function decryptNewMessages() {
  if (!S.sharedKey) return
  let changed = false
  for (const m of S.messages) {
    if (S.decryptedCache[m.id] !== undefined) continue
    const plain = await decryptMessage(S.sharedKey, m.encryptedPayload, m.iv)
    S.decryptedCache[m.id] = plain
    changed = true
    const { name, color } = parsePayload(plain)
    if (name && m.senderTag && S.nameMap[m.senderTag] !== name) S.nameMap[m.senderTag] = name
    if (color && m.senderTag && S.colorMap[m.senderTag] !== color) S.colorMap[m.senderTag] = color
  }
  if (changed) {
    renderMessages(true)
    updateChatListLastMessage()
    scrollToBottom()
  }
}

async function decryptNewPrivates() {
  if (!S.sharedKey) return
  let changed = false
  for (const m of S.privateMsgs) {
    if (S.privateCache[m.id] !== undefined) continue
    S.privateCache[m.id] = await decryptMessage(S.sharedKey, m.encryptedPayload, m.iv)
    changed = true
  }
  if (changed) renderPrivateThread()
}

function scrollToBottom() {
  if (els.bottom) els.bottom.scrollIntoView({ behavior: 'smooth' })
}

// ── Push notifications (port of the room-page push effects) ──────────────────
function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4)
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/')
  const raw = atob(base64)
  return Uint8Array.from(raw, c => c.charCodeAt(0))
}

// Detect push support (on iOS, Notification only exists once installed to home screen)
function detectNotifState() {
  if (!('Notification' in window) || !('PushManager' in window) || !('serviceWorker' in navigator)) return
  if (!VAPID_PUBLIC_KEY) return
  const p = Notification.permission
  S.notifState = p === 'granted' ? 'granted' : p === 'denied' ? 'denied' : 'idle'
}

// Requires notification permission to already be granted
async function subscribeToPush() {
  const reg = await navigator.serviceWorker.ready
  const wantKey = urlBase64ToUint8Array(VAPID_PUBLIC_KEY)
  let sub = await reg.pushManager.getSubscription()
  if (sub && sub.options && sub.options.applicationServerKey) {
    // Server VAPID key changed (e.g. Redis wiped) — the old subscription is dead, replace it
    const cur = new Uint8Array(sub.options.applicationServerKey)
    if (cur.length !== wantKey.length || cur.some((b, i) => b !== wantKey[i])) {
      await sub.unsubscribe()
      sub = null
    }
  }
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: wantKey })
  await postJson('subscribe', { roomId: ROOM_ID, tag: S.myTag, subscription: sub.toJSON() })
}

function updateBell() {
  if (els.bellBtn) els.bellBtn.style.display = S.notifState === 'idle' ? '' : 'none'
}

// Must run from a user gesture (tap) — iOS requirement
async function enableNotifications() {
  try {
    const perm = await Notification.requestPermission()
    S.notifState = perm === 'granted' ? 'granted' : perm === 'denied' ? 'denied' : 'idle'
  } catch {}
  updateBell()
  if (S.notifState === 'granted' && S.myTag) subscribeToPush().catch(() => {})
}

// ── Send actions ──────────────────────────────────────────────────────────────
async function sendText() {
  const text = els.mainText ? els.mainText.value : ''
  if (!text.trim() || !S.sharedKey) return
  const { encryptedPayload, iv } = await encryptMessage(S.sharedKey, text.trim(), S.displayName, S.bubbleColor)
  await postJson('send-message', { roomId: ROOM_ID, encryptedPayload, iv, senderTag: S.myTag })
  els.mainText.value = ''
}

async function sendFile(file) {
  if (!S.sharedKey) return
  const b64 = await new Promise((res, rej) => {
    const r = new FileReader()
    r.onload = () => res(r.result)
    r.onerror = rej
    r.readAsDataURL(file)
  })
  const { encryptedPayload, iv } = await encryptMessage(S.sharedKey, b64, S.displayName, S.bubbleColor, file)
  await postJson('send-message', { roomId: ROOM_ID, encryptedPayload, iv, senderTag: S.myTag })
}

// ── Private actions ───────────────────────────────────────────────────────────
function startPrivate(otherTag) {
  if (!otherTag || otherTag === S.myTag) return
  S.activePrivate = otherTag
  S.privateMinimized = false
  S.privateMenuFor = null
  renderMessages()
  renderPrivate()
}

async function sendPrivate() {
  const text = els.privText ? els.privText.value : ''
  if (!text.trim() || !S.sharedKey || !S.activePrivate || !S.myTag) return
  const members = [S.myTag, S.activePrivate].sort()
  const { encryptedPayload, iv } = await encryptMessage(S.sharedKey, text.trim(), S.displayName, S.bubbleColor)
  await postJson('send-private-message', { roomId: ROOM_ID, encryptedPayload, iv, senderTag: S.myTag, members })
  els.privText.value = ''
}

// Drag the handle to resize the pane up/down
function startPrivateDrag(e) {
  e.preventDefault()
  const startY = e.touches ? e.touches[0].clientY : e.clientY
  const startH = S.privateHeight
  const move = ev => {
    const y = ev.touches ? ev.touches[0].clientY : ev.clientY
    const next = Math.max(120, Math.min(window.innerHeight * 0.7, startH + (startY - y)))
    S.privateHeight = next
    if (els.pane) els.pane.style.height = next + 'px'
  }
  const up = () => {
    window.removeEventListener('mousemove', move)
    window.removeEventListener('mouseup', up)
    window.removeEventListener('touchmove', move)
    window.removeEventListener('touchend', up)
  }
  window.addEventListener('mousemove', move)
  window.addEventListener('mouseup', up)
  window.addEventListener('touchmove', move, { passive: false })
  window.addEventListener('touchend', up)
}

// ── Name editing + color picking ──────────────────────────────────────────────
function commitName() {
  const trimmed = S.nameInput.trim()
  if (trimmed) {
    sessionStorage.setItem(`whispr:${ROOM_ID}:displayName`, trimmed)
    S.displayName = trimmed
  }
  S.editingName = false
}

// Live color update without rebuilding the DOM (keeps the native color dialog open)
function applyLiveColor(c, hexInput) {
  sessionStorage.setItem(`whispr:${ROOM_ID}:bubbleColor`, c)
  S.bubbleColor = c
  S.colorInput = c
  if (hexInput && hexInput.value !== c) hexInput.value = c
  if (els.msgs) els.msgs.querySelectorAll('[data-mine="1"]').forEach(b => { b.style.background = c })
  if (els.colorDot) els.colorDot.style.background = c
}

// Close color picker on outside click
function pickerOutside(e) {
  if (!S.pickingColor) return
  if (els.colorPicker && !els.colorPicker.contains(e.target)) { S.pickingColor = false; renderMessages() }
}
document.addEventListener('mousedown', pickerOutside)
document.addEventListener('touchstart', pickerOutside)

// ── Render: phase screens ─────────────────────────────────────────────────────
function renderPhase() {
  if (S.phase === 'chatting') { buildChat(); return }
  els.outer = null; els.msgs = null; els.privateSlot = null
  root.innerHTML = ''

  if (S.phase === 'loading') { root.append(Screen(Dim(null, 'connecting...'))); return }

  if (S.phase === 'expired') {
    root.append(Screen(
      Dim(null, S.status || 'this link has expired or does not exist.'),
      BackLink(() => { location.href = BASE }, '← back')))
    return
  }

  if (S.phase === 'pin') {
    let errEl
    const showErr = m => { errEl.textContent = m; errEl.style.display = m ? '' : 'none' }
    const input = h('input', {
      type: 'text', placeholder: 'enter pin', maxLength: 20, autocomplete: 'off', spellcheck: false, style: inputStyle,
      onInput: e => { if (e.target.value.length > 20) e.target.value = e.target.value.slice(0, 20); showErr('') },
      onKeyDown: e => { if (e.key === 'Enter') submit() },
    })
    async function submit() {
      const trimmed = input.value.trim()
      if (trimmed.length < 4) { showErr('min 4 characters'); return }
      const expectedId = await pinToRoomId(trimmed)
      if (expectedId !== ROOM_ID) { showErr('wrong pin'); return }
      showErr('')
      sessionStorage.setItem(`whispr:${ROOM_ID}:pin`, trimmed)
      init()
    }
    errEl = Dim({ color: '#f66', fontSize: 12, display: S.pinError ? '' : 'none' }, S.pinError || '')
    S.pinError = ''
    root.append(Screen(
      h('div', { style: { display: 'flex', flexDirection: 'column', gap: 10, width: '100%', maxWidth: 340 } },
        Dim(null, 'enter the pin to join this chat.'),
        input, errEl,
        h('button', { onClick: submit, style: btnStyle }, 'join'),
        BackLink(() => { location.href = BASE }, '← back'))))
    setTimeout(() => input.focus(), 0)
    return
  }

  if (S.phase === 'password') {
    let errEl
    const showErr = m => { errEl.textContent = m; errEl.style.display = m ? '' : 'none' }
    const input = h('input', {
      type: 'password', placeholder: 'enter password', style: inputStyle,
      onKeyDown: e => { if (e.key === 'Enter') submit() },
    })
    async function submit() {
      const infoRes = await fetch(api('room-info') + '&roomId=' + encodeURIComponent(ROOM_ID))
      const info = await infoRes.json()
      const hashed = await hashPassword(input.value)
      if (hashed !== info.passwordHash) { showErr('wrong password'); return }
      showErr('')
      init(true)
    }
    errEl = Dim({ color: '#f66', fontSize: 12, display: 'none' }, '')
    root.append(Screen(
      h('div', { style: { display: 'flex', flexDirection: 'column', gap: 10, width: '100%', maxWidth: 340 } },
        Dim(null, 'this chat is password protected.'),
        input, errEl,
        h('button', { onClick: submit, style: btnStyle }, 'enter'),
        BackLink(() => { location.href = BASE }, '← back'))))
    setTimeout(() => input.focus(), 0)
    return
  }

  if (S.phase === 'waiting') {
    root.append(Screen(
      Dim(null, 'waiting for the other person to join...'),
      Dim({ fontSize: 11, marginTop: 6, opacity: 0.5 }, 'share the link to start the encrypted chat')))
  }
}

// ── Render: chat layout (built once; inputs are persistent nodes) ─────────────
function buildChat() {
  if (els.outer) { renderMessages(); renderPrivate(); return }
  root.innerHTML = ''
  const outer = h('div', { style: outerStyle })

  if (S.isApp) {
    outer.append(h('div', { style: { padding: '10px 14px 8px', borderBottom: '1px solid #1a1a1a' } },
      h('button', {
        onClick: () => { location.href = BASE + '?app' },
        style: { background: 'none', border: 'none', color: '#3a3a3a', fontFamily: 'monospace', fontSize: 14, cursor: 'pointer', padding: 0, letterSpacing: 1 },
      }, '← whispr')))
  }

  els.msgs = h('div', { style: msgsStyle })
  els.bottom = h('div')
  outer.append(els.msgs)

  // Slot for the private pane / pill (display:contents so the pane joins the flex column)
  els.privateSlot = h('div', { style: { display: 'contents' } })
  outer.append(els.privateSlot)

  const fileInput = h('input', {
    type: 'file', style: { display: 'none' },
    onChange: e => { if (e.target.files[0]) sendFile(e.target.files[0]); e.target.value = '' },
  })
  els.mainText = h('textarea', {
    style: textareaStyle, placeholder: 'message', rows: 1,
    onKeyDown: e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendText() } },
  })
  els.bellBtn = h('button', { onClick: enableNotifications, style: iconBtnStyle, title: 'enable notifications' })
  els.bellBtn.innerHTML = BELL_SVG
  els.bellBtn.style.display = S.notifState === 'idle' ? '' : 'none'
  outer.append(h('div', { style: inputBarStyle },
    fileInput,
    els.bellBtn,
    h('button', { onClick: () => fileInput.click(), style: iconBtnStyle, title: 'attach file' }, '⊕'),
    els.mainText,
    h('button', { onClick: sendText, style: iconBtnStyle, title: 'send' }, '↑')))

  root.append(outer)
  els.outer = outer
  renderMessages()
  renderPrivate()
}

// ── Render: message list ──────────────────────────────────────────────────────
function renderMessages(fromPoll = false) {
  if (!els.msgs) return
  // Don't rebuild under the user's cursor while they're editing their name or
  // picking a color — flush the deferred render when they finish.
  if (fromPoll && (S.editingName || S.pickingColor)) { dirtyMessages = true; return }
  dirtyMessages = false
  els.msgs.innerHTML = ''
  els.colorPicker = null
  els.colorDot = null

  const firstInRun = new Set()
  S.messages.forEach((m, i) => {
    if (i === 0 || S.messages[i - 1].senderTag !== m.senderTag) firstInRun.add(m.id)
  })
  for (const m of S.messages) els.msgs.append(buildMessageRow(m, firstInRun.has(m.id)))

  if (S.messages.length === 0) {
    els.msgs.append(Dim({ textAlign: 'center', marginTop: 60 },
      `e2e encrypted · messages wipe ${TTL_TEXT.msg} after last activity · room stays for ${TTL_TEXT.room}`))
  }
  els.msgs.append(els.bottom)
}

function buildMessageRow(m, showLabel) {
  const isMe = m.senderTag === S.myTag
  const plain = S.decryptedCache[m.id]
  const { text: msgText, isFile, fileName, fileType } = parsePayload(plain)
  const isDataUrl = msgText && msgText.startsWith('data:')
  const labelText = isMe
    ? (S.displayName || m.senderTag.slice(0, 5))
    : (S.nameMap[m.senderTag] || m.senderTag.slice(0, 5))
  const bgColor = isMe ? (S.bubbleColor || '#2a2a2a') : (S.colorMap[m.senderTag] || '#1e1e1e')

  const bubble = h('div', {
    style: { ...bubbleStyle, background: bgColor, maxWidth: '72%', cursor: isMe ? 'default' : 'pointer' },
    onClick: isMe ? null : () => { S.privateMenuFor = S.privateMenuFor === m.id ? null : m.id; renderMessages() },
  })
  if (isMe) bubble.dataset.mine = '1'

  if (showLabel) bubble.append(buildLabelRow(isMe, labelText))

  if (plain === undefined) bubble.append(Dim({ fontSize: 12 }, 'decrypting...'))
  if (msgText && isDataUrl && isFile && fileType && fileType.startsWith('image/')) {
    bubble.append(h('img', { src: msgText, alt: fileName || 'image', style: { maxWidth: '100%', borderRadius: 6, display: 'block' } }))
  }
  if (msgText && isDataUrl && isFile && !(fileType && fileType.startsWith('image/'))) {
    bubble.append(h('a', { href: msgText, download: fileName || '', style: { color: '#aaa', fontSize: 13 } }, '↓ ' + fileName))
  }
  if (msgText && !isDataUrl) {
    bubble.append(h('span', { style: { fontSize: 14, lineHeight: 1.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } }, msgText))
  }
  bubble.append(h('span', { style: { fontSize: 10, opacity: 0.35, display: 'block', marginTop: 4, textAlign: isMe ? 'right' : 'left' } },
    new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })))

  const row = h('div', { style: { display: 'flex', flexDirection: 'column', alignItems: isMe ? 'flex-end' : 'flex-start', marginBottom: 6 } },
    h('div', { style: { display: 'flex', justifyContent: isMe ? 'flex-end' : 'flex-start', width: '100%' } }, bubble))

  if (!isMe && S.privateMenuFor === m.id) {
    row.append(h('button', { onClick: () => startPrivate(m.senderTag), style: { ...privateActionBtnStyle, display: 'flex', alignItems: 'center', gap: 5 } },
      lockIcon(10), 'message privately'))
  }
  return row
}

function buildLabelRow(isMe, labelText) {
  const row = h('div', {
    style: { position: 'relative', display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'rgba(255,255,255,0.35)', fontFamily: 'monospace', marginBottom: 4, cursor: isMe ? 'pointer' : 'default', userSelect: 'none' },
    onClick: isMe ? () => {
      if (!S.editingName && !S.pickingColor) { S.editingName = true; S.nameInput = S.displayName || ''; renderMessages() }
    } : null,
  })

  // Color dot (visible while editing name or picking color)
  if (isMe && (S.editingName || S.pickingColor)) {
    const dot = h('span', {
      onMouseDown: e => e.preventDefault(),
      onClick: e => {
        e.stopPropagation()
        if (S.editingName) commitName()
        S.colorInput = S.bubbleColor || '#2a2a2a'
        S.pickingColor = true
        renderMessages()
      },
      title: 'change bubble color',
      style: { display: 'inline-block', width: 10, height: 10, borderRadius: '50%', background: S.bubbleColor || '#2a2a2a', border: '1px solid rgba(255,255,255,0.4)', cursor: 'pointer', flexShrink: 0 },
    })
    els.colorDot = dot
    row.append(dot)
  }

  if (isMe && S.editingName) {
    const input = h('input', {
      value: S.nameInput,
      onInput: e => { if (e.target.value.length > 24) e.target.value = e.target.value.slice(0, 24); S.nameInput = e.target.value },
      onBlur: () => { commitName(); renderMessages() },
      onKeyDown: e => {
        if (e.key === 'Enter') e.target.blur()
        if (e.key === 'Escape') { S.editingName = false; S.nameInput = S.displayName || ''; renderMessages() }
      },
      style: { background: 'transparent', border: 'none', borderBottom: '1px solid rgba(255,255,255,0.35)', color: 'rgba(255,255,255,0.6)', fontFamily: 'monospace', fontSize: 11, outline: 'none', padding: '0 2px', width: 90 },
    })
    row.append(input)
    setTimeout(() => input.focus(), 0)
  } else {
    row.append(labelText)
  }

  if (isMe && S.pickingColor) row.append(buildColorPicker())
  return row
}

function buildColorPicker() {
  let hexInput
  const swatches = THEME_COLORS.map(c => h('span', {
    onClick: () => {
      sessionStorage.setItem(`whispr:${ROOM_ID}:bubbleColor`, c)
      S.bubbleColor = c
      S.colorInput = c
      S.pickingColor = false
      renderMessages()
    },
    style: {
      display: 'inline-block', width: 18, height: 18, borderRadius: '50%', background: c,
      border: (S.bubbleColor || '#2a2a2a') === c ? '2px solid rgba(255,255,255,0.7)' : '1px solid rgba(255,255,255,0.2)',
      cursor: 'pointer',
    },
  }))
  const colorWheel = h('label', {
    title: 'pick any color',
    style: { display: 'inline-block', width: 18, height: 18, borderRadius: '50%', background: 'conic-gradient(red, magenta, blue, cyan, lime, yellow, red)', border: '1px solid rgba(255,255,255,0.2)', cursor: 'pointer', position: 'relative', overflow: 'hidden' },
  },
    h('input', {
      type: 'color',
      value: /^#[0-9a-f]{6}$/i.test(S.bubbleColor || '') ? S.bubbleColor : '#2a2a2a',
      onInput: e => applyLiveColor(e.target.value, hexInput),
      style: { position: 'absolute', inset: 0, width: '100%', height: '100%', opacity: 0, cursor: 'pointer', border: 'none', padding: 0, margin: 0 },
    }))
  hexInput = h('input', {
    value: S.colorInput, placeholder: '#hex or rgb', spellcheck: false,
    onInput: e => {
      if (e.target.value.length > 7) e.target.value = e.target.value.slice(0, 7)
      S.colorInput = e.target.value
      if (/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(S.colorInput)) applyLiveColor(S.colorInput, null)
    },
    style: { background: 'transparent', border: '1px solid rgba(255,255,255,0.2)', borderRadius: 6, color: '#ccc', fontFamily: 'monospace', fontSize: 11, outline: 'none', padding: '4px 6px', width: '100%', boxSizing: 'border-box' },
  })
  const picker = h('div', {
    onClick: e => e.stopPropagation(),
    style: { position: 'absolute', top: '100%', right: 0, marginTop: 6, zIndex: 10, width: 180, boxSizing: 'border-box', background: '#1e1e1e', border: '1px solid #2a2a2a', borderRadius: 10, padding: 10, boxShadow: '0 4px 16px rgba(0,0,0,0.4)', display: 'flex', flexDirection: 'column', gap: 8, cursor: 'default' },
  },
    h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 6 } }, swatches, colorWheel),
    hexInput)
  els.colorPicker = picker
  return picker
}

// ── Render: private pane ──────────────────────────────────────────────────────
function privateLabel() {
  return S.activePrivate ? (S.nameMap[S.activePrivate] || S.activePrivate.slice(0, 5)) : ''
}

function renderPrivate() {
  if (!els.privateSlot) return
  els.privateSlot.innerHTML = ''
  els.pane = null; els.paneThread = null; els.privText = null

  if (!S.activePrivate) return

  if (S.privateMinimized) {
    els.privateSlot.append(h('button', {
      onClick: () => { S.privateMinimized = false; renderPrivate() },
      style: { ...privatePillStyle, display: 'flex', alignItems: 'center', gap: 6 },
    }, lockIcon(11), `private chat with ${privateLabel()} · open`))
    return
  }

  els.paneThread = h('div', { style: privateMsgsStyle })
  els.paneBottom = h('div')
  els.privText = h('textarea', {
    style: textareaStyle, placeholder: 'private message', rows: 1,
    onKeyDown: e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendPrivate() } },
  })
  els.pane = h('div', { style: { ...privatePaneStyle, height: S.privateHeight } },
    h('div', { style: privateHandleStyle, onMouseDown: startPrivateDrag, onTouchStart: startPrivateDrag },
      h('div', { style: { width: 36, height: 4, borderRadius: 2, background: '#3a3a3a' } })),
    h('div', { style: privateHeaderStyle },
      h('span', { style: { fontSize: 12, color: '#888', fontFamily: 'monospace', display: 'flex', alignItems: 'center', gap: 6 } },
        lockIcon(11), `private · ${privateLabel()}`),
      h('div', { style: { display: 'flex', gap: 2 } },
        h('button', { onClick: () => { S.privateMinimized = true; renderPrivate() }, style: privateIconBtn, title: 'minimize' }, '▾'),
        h('button', { onClick: () => { S.activePrivate = null; renderPrivate() }, style: privateIconBtn, title: 'close' }, '✕'))),
    els.paneThread,
    h('div', { style: privateInputBarStyle },
      els.privText,
      h('button', { onClick: sendPrivate, style: iconBtnStyle, title: 'send' }, '↑')))
  els.privateSlot.append(els.pane)
  renderPrivateThread()
}

function renderPrivateThread() {
  if (!els.paneThread) return
  els.paneThread.innerHTML = ''
  const pair = S.activePrivate ? [S.myTag, S.activePrivate].sort().join('|') : null
  const thread = pair
    ? S.privateMsgs.filter(m => (m.members || []).slice().sort().join('|') === pair)
    : []
  for (const m of thread) {
    const isMe = m.senderTag === S.myTag
    const plain = S.privateCache[m.id]
    const { text: msgText } = parsePayload(plain)
    els.paneThread.append(
      h('div', { style: { display: 'flex', justifyContent: isMe ? 'flex-end' : 'flex-start', marginBottom: 6 } },
        h('div', { style: { ...bubbleStyle, background: isMe ? (S.bubbleColor || '#2a2a2a') : '#1e1e1e', maxWidth: '80%' } },
          plain === undefined
            ? Dim({ fontSize: 12 }, 'decrypting...')
            : h('span', { style: { fontSize: 14, lineHeight: 1.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } }, msgText),
          h('span', { style: { fontSize: 10, opacity: 0.35, display: 'block', marginTop: 4, textAlign: isMe ? 'right' : 'left' } },
            new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })))))
  }
  if (thread.length === 0) {
    els.paneThread.append(Dim({ textAlign: 'center', marginTop: 20, fontSize: 12 }, 'private · only you two can see this'))
  }
  els.paneThread.append(els.paneBottom)
  els.paneBottom.scrollIntoView({ behavior: 'smooth' })
}

// ── Start ─────────────────────────────────────────────────────────────────────
S.isApp = window.matchMedia('(display-mode: standalone)').matches || !!window.navigator.standalone
detectNotifState()
renderPhase() // 'loading'
init()
JS);
}


/* ═══════════════════════════════════════════════════════════════════════════════
 *  CLI — `php whispr.php selftest` checks the box (extensions, Redis, and the
 *  Web Push crypto against the official RFC 8291 test vector);
 *  `php whispr.php vapid` prints the VAPID public key in use.
 * ═══════════════════════════════════════════════════════════════════════════════ */

function cli_main(array $argv): void {
    $cmd = $argv[1] ?? '';
    if ($cmd === 'vapid') {
        $v = vapid_keys();
        if (!$v) { fwrite(STDERR, "no VAPID keys available — is Redis running and ext-openssl loaded?\n"); exit(1); }
        $src = getenv('WHISPR_VAPID_PUBLIC_KEY') ? 'from environment' : 'auto-generated, stored in Redis';
        echo "VAPID public key ({$src}):\n{$v['pub']}\n";
        return;
    }
    if ($cmd === 'selftest') { cli_selftest(); return; }
    echo "whispr — run it as a web app:   php -S 0.0.0.0:8080 " . basename(__FILE__) . "\n\n"
       . "CLI commands:\n"
       . "  selftest   check PHP extensions, Redis, and the Web Push crypto (RFC 8291/8292)\n"
       . "  vapid      print the VAPID public key used for push notifications\n";
}

function cli_selftest(): void {
    $fail = 0;
    $check = function (string $name, bool $ok, string $note = '') use (&$fail) {
        echo ($ok ? '  ok    ' : '  FAIL  ') . $name . ($note !== '' ? " — {$note}" : '') . "\n";
        if (!$ok) $fail++;
    };

    echo "whispr selftest\n";
    $check('PHP >= 8.0', PHP_VERSION_ID >= 80000, 'running ' . PHP_VERSION);
    $check('ext-openssl (Web Push crypto)', extension_loaded('openssl'));
    $check('hash_hkdf (Web Push key derivation)', function_exists('hash_hkdf'));
    echo extension_loaded('curl')
        ? "  ok    ext-curl (parallel push sends)\n"
        : "  warn  ext-curl missing — pushes fall back to slower sequential requests\n";

    try { store()->cmd('PING'); $check('Redis connection', true, REDIS_HOST); }
    catch (Throwable $e) { $check('Redis connection', false, $e->getMessage()); }

    // VAPID: sign a JWT, then verify it with the corresponding public key
    try {
        $kp = ec_generate_keys();
        $jwt = vapid_jwt('https://example.com', $kp);
        [$hd, $cl, $sg] = explode('.', $jwt);
        $sig = b64url_decode($sg);
        $derInt = function (string $i): string { // raw 32-byte int → DER INTEGER
            $i = ltrim($i, "\x00");
            if ($i === '' || ord($i[0]) > 127) $i = "\x00" . $i;
            return "\x02" . chr(strlen($i)) . $i;
        };
        $rs = $derInt(substr($sig, 0, 32)) . $derInt(substr($sig, 32));
        $ok = openssl_verify("{$hd}.{$cl}", "\x30" . chr(strlen($rs)) . $rs,
                             ec_pub_pem(b64url_decode($kp['pub'])), OPENSSL_ALGO_SHA256) === 1;
        $check('VAPID ES256 signing (RFC 8292)', $ok);
    } catch (Throwable $e) { $check('VAPID ES256 signing (RFC 8292)', false, $e->getMessage()); }

    // Payload encryption: replay the official test vector from RFC 8291 §5
    try {
        $out = webpush_encrypt(
            'When I grow up, I want to be a watermelon',
            'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4', // ua_public
            'BTBZMqHH6r4Tts7J_aSIgg',                                                                 // auth_secret
            ec_priv_pem(b64url_decode('yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw'),                 // as_private
                        b64url_decode('BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8')),
            b64url_decode('DGv6ra1nlYgDCS1FRnbzlw')                                                  // salt
        );
        $expected = 'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLoc'
                  . 'InmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN';
        $check('Web Push payload encryption (RFC 8291 test vector)', b64url($out) === $expected);
    } catch (Throwable $e) { $check('Web Push payload encryption (RFC 8291 test vector)', false, $e->getMessage()); }

    echo $fail === 0 ? "all good\n" : "{$fail} check(s) failed\n";
    exit($fail === 0 ? 0 : 1);
}

if (PHP_SAPI === 'cli') { cli_main($argv ?? []); exit; }


/* ═══════════════════════════════════════════════════════════════════════════════
 *  ROUTER — query-string based so it works with zero rewrite rules
 * ═══════════════════════════════════════════════════════════════════════════════ */

if (isset($_GET['api']))   handle_api((string)$_GET['api']);
if (isset($_GET['asset'])) serve_asset((string)$_GET['asset']);
if (isset($_GET['room']))  page_room((string)$_GET['room']);
if (isset($_GET['p']))     page_p();
if (isset($_GET['app']))   page_app();
if (!empty($_GET)) { header('Location: ' . self_base()); exit; }  // unknown → home
page_home();
