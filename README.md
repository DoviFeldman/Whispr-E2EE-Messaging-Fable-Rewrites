# Whispr-E2EE-Messaging-Fable-Rewrites

Single-file rewrites of the [Whispr E2EE temp-messaging app](https://github.com/DoviFeldman/Whispr-E2EE-Temp-Messaging). All documentation, install instructions, and configuration live as comments at the top of each file.

| File | What it is |
|---|---|
| `whispr.php` | The entire app in one PHP file — self-host on any Linux box with Redis. Same UI, same features, byte-compatible encryption (PBKDF2 → AES-GCM PIN chats, ECDH P-256 legacy chats). Deletion times are two constants at the top. Web Push notifications built in, zero config — the file implements RFC 8291/8292 itself (VAPID keys auto-generate into Redis; `php whispr.php selftest` checks your box against the official RFC test vector). |
| `whispr-esp32/whispr-esp32.ino` | Bare-bones Arduino sketch: an ESP32 serves the chat (PIN chats + passwords only, RAM storage, same browser-side E2EE). Needs TLS in front (e.g. Cloudflare Tunnel) — see the README in the sketch. |
| `prompt.txt` | The prompt that produced these rewrites. |
