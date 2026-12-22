// ======= esp.ino — self-drawing maze build =======
// Self-drawing mazes (like PC/web miner): on maze_init / maze_state /
// catch ack the miner sends miner_drawing, generates the maze locally
// from the node-sent seed_hex (exact node generation port below),
// verifies keccak root vs node maze_root, and mines on the local maze.
// Mismatch/failure falls back to the node-sent maze (dense array or
// sparse {"open":[...]} wire, both stream-parsed). MAX_MAZE_DIM=24.
// ======= FIXED BUILD — esp_nolib_fixed.ino =======
// Base: esp_nolib.ino sha256 8d28487052b3c2ed342d3f0cfa96c8a54f9b6c8277724674bf159ea58a6c28ae
// Fixes (2026-11-26, miner-side only; maze algorithm, signing, move-auth
// canonical JSON, memory challenge, PoW and block signing unchanged):
//  1. Maze parse: any message carrying a "maze" array now uses a streaming
//     parser (streamParseMaze) writing 1 byte per cell straight into a
//     malloc'd buffer, and the generic JSON arena only ever sees the
//     message with the maze array redacted to []. A dim-16 maze is ~25 KiB
//     JSON / 4 KiB cells instead of a ~638 KiB arena. Oversize mazes
//     (dim > MAX_MAZE_DIM) still redact so the size field reaches the
//     oversize wait path.
//  2. Node choice: MCX_NODE_HOST only (seed IP by default, manual
//     IP/host in config). No automatic node discovery.
//  3. NTP no longer gates registration: on WS connect the miner registers
//     anyway; a wrong clock is rejected by the node (registration_failed).
//  4. Maze-state timeout 10 s -> 120 s (node cold generation up to 120 s);
//     no duplicate get_maze_state while one is outstanding.
//  5. wall_hit no longer adopts movenonce (it carries the ATTEMPTED nonce).
//  6. Ghost cell is read from maze_init/maze_state/maze_move_ack/wall_hit/
//     wall_hit_solved and treated as blocked in BFS (isGhostCell).
//  7. NOT FIXED: produce_block / 96 KiB cap — see note at MCX_MAX_JSON_BYTES.
//  8. setup() logs esp_reset_reason() at every boot (brownout diagnosis).
//  9. Sealed-in stall (harness run-1 root cause, verified by reconstructing
//     the dim-11 maze from the node seed): the node sealed cell (5,3,4) —
//     the first step of the base maze's ONLY route from (5,3,3) to (1,4,7)
//     — after checking the path on the mutate_maze_walls-mutated maze
//     (nonce 109), not the base maze the miner plans on. The authoritative
//     maze then had no path and no resync could fix it. Miner-side fix:
//     track reported-sealed cells separately (gSealed), retry BFS ignoring
//     sealed cells (the node validates moves against the base maze only —
//     SEAL-1, as the PC miner does), retry ignoring the ghost cell, and
//     back off: no-path resyncs are rate-limited, never clobber the
//     backoff, and a genuinely pathless maze slow-polls instead of
//     reconnect-spinning. The node-side fix (seal check must use the base
//     maze) is NOT in this file — see report. Also: opened_walls no longer
//     opens base walls in the local copy (the node never opens them).
// ==================================================
// No libraries to download: only the Arduino-ESP32 core itself (WiFi,
// Preferences, LittleFS are bundled with the core). Crypto is in-file.
// Works on Arduino-ESP32 3.3 and 4.0. Sketch folder: esp.ino only.
// ======= Config for user — FILL THESE IN before flashing =======
// WiFi: your network name and password. The ESP32 only does 2.4 GHz — a
// 5 GHz network will NEVER connect. If your router merges both bands under
// one name, use a 2.4 GHz-only network instead.
#define WIFI_SSID              "YOUR WIFI SSID"
#define WIFI_PASSWORD          "YOUR WIFI PASSWORD"

// Node: the Munex node this miner connects to (host + port). Default is
// Xaver's seed. If your node runs on your own PC, put its LAN IP here,
// e.g. "192.168.1.10", port 8080.
#define MCX_NODE_HOST          "62.83.173.198"
#define MCX_NODE_PORT          8080

// No automatic node discovery: the miner connects to MCX_NODE_HOST
// above (seed node by default). To use another node, change
// MCX_NODE_HOST / MCX_NODE_PORT to that node's IP/host and port.

// Wallet: the wallet address is DERIVED from the private key — you do NOT
// type an address here. Two options:
//   1) Leave "" : the miner generates a fresh key once and keeps it in NVS
//      (it survives reboots). The wallet address is printed at boot.
//   2) Paste your existing 64-hex private key here to mine with that
//      wallet instead (e.g. the key from your node, miner or website
//      wallet). NEVER share this key — whoever has it owns the wallet.
#define MCX_PRIVKEY_HEX        ""

// Safety double-check ONLY — leave "" unless you know why you need it.
// If set, it MUST equal the address derived from the key above (0x + 40
// hex), or the miner refuses to boot. It does NOT choose your wallet.
#define MCX_WALLET_OVERRIDE    ""

// Miner name. Leave "" to use the derived ID (PC_ + 32 hex). If set, it
// must start with the derived ID and may only add an "_suffix".
#define MCX_MINER_ID_OVERRIDE  ""
#define MCX_CHAIN_ID           6621  // TESTNET. 6620 is mainnet; the node
                                        // verifies move signatures against
                                        // its own chain id, so 6620 gets
                                        // SIG FAIL on the testnet.

#define WDT_TIMEOUT_S                 30
#define WIFI_CONNECT_TIMEOUT_MS       20000
#define WIFI_MAX_BACKOFF_MS           60000
#define WS_RECONNECT_MIN_MS           3000
#define WS_RECONNECT_MAX_MS           60000
#define WS_SILENCE_TIMEOUT_MS         120000
#define REGISTER_TIMEOUT_MS           35000
#define CHALLENGE_TIMEOUT_MS          55000  // node expires challenge at 60 s; separate from register timer
#define CHALLENGE_SLICE_MS               45  // use most of each loop slice during the memory challenge
#define NTP_REGISTER_WAIT_MS          90000  // wait for a valid clock before first register (node allows +/-120 s)
#define MOVE_ACK_TIMEOUT_MS           12000
#define MAZE_STATE_TIMEOUT_MS         120000  // node cold maze gen takes up to 120 s
#define RESYNC_MIN_INTERVAL_MS          2000   // at most one get_maze_state per 2 s (hammer guard)
#define NO_PATH_SLOW_POLL_MS            30000  // genuinely pathless maze: poll state every 30 s
#define POW_ACK_TIMEOUT_MS            12000
#define POW_MAX_SOLVE_MS              45000
#define MAZE_WAIT_TIMEOUT_MS          90000
#define UPTIME_PING_INTERVAL_MS       10000
#define BALANCE_POLL_MS               30000
#define NTP_MAX_WAIT_MS               180000
#define MIN_FREE_HEAP                 40000
#define MAX_MEM_CHALLENGE_BYTES       (64u * 1024u * 1024u)
#define MAX_CONSECUTIVE_FAILS         5

#define MOVE_PACING_MS                150
#define MAX_MAZE_DIM                  24
#define NO_PATH_RESYNC_LIMIT          3
// local patch (tuning): upstream 0.20 / 0.05. An "explore" step replaces the shortest-path (BFS) step
// by the learner's favourite open direction, so at 0.20 about 1 move in 10 left the shortest route
// (measured: 62 of 607 moves) and gave the ghost time to catch up. Lowered to keep to the route.
#define AI_EPS_START                  0.03f
#define AI_EPS_MIN                    0.01f
#define AI_EPS_DECAY                  0.999f
static_assert(AI_EPS_MIN <= AI_EPS_START, "AI_EPS_MIN must not exceed AI_EPS_START");
#define AI_LEARNING_RATE              0.08f
#define AI_GAMMA                      0.90f
#define AI_R_REWARD_STEP              1.0f
#define AI_R_GOAL                     10.0f
#define AI_R_WALL                     (-2.0f)
#define AI_R_REJECT                   (-1.0f)
#define AI_R_GHOST                    (-5.0f)

#define AI_USE_LLM                    1
#define AI_LLM_INT8                   1
#define AI_MODEL_FS_PATH              "/mcx_model.bin"
#define AI_TOKENIZER_FS_PATH          "/mcx_tok.bin"
#define AI_LLM_PROMPT                 "Munex maze. Choose one direction east west north south up down. Next move:"
// ======= End user config =======

// Forward declarations needed by Arduino's automatic prototype generation
// after consolidating helper headers into this single sketch file.
#include <stdint.h>
#include <stddef.h>
struct Mj;
struct MjKV;
struct Arena;
struct MjParser;
struct OutBuf;
struct MazeStream;
enum MjType : uint8_t;
struct Cfg;
struct QT;
struct Model;
struct Scratch;
struct McxConsensusRng;   // local patch: arduino-cli prototypes need these declared up here
struct McxGenCtx;         // (upstream commit 9845938 forgot them)
struct Utf8Stream;          // local patch: the Arduino prototype generator needs it before its definition
struct BpeTokenizer;
typedef uint32_t McxFe[8];   // secp256k1 limb array (crypto section below)
struct McxPoint;
struct McxSha256Ctx;
struct uECC_Curve_t { int unused; };
typedef const struct uECC_Curve_t* uECC_Curve;
typedef int (*uECC_RNG_Function)(uint8_t* dest, unsigned size);
// Forward declarations for the in-file shims (no third-party libraries).
// WStype_t is a full definition here so the auto-generated prototype of
// onWsEvent() — which takes a WStype_t — always sees it.
enum WStype_t {
  WStype_ERROR = 0,
  WStype_DISCONNECTED = 1,
  WStype_CONNECTED = 2,
  WStype_TEXT = 3,
  WStype_BIN = 4,
  WStype_FRAGMENT_TEXT_START = 5,
  WStype_FRAGMENT_BIN_START = 6,
  WStype_FRAGMENT = 7,
  WStype_FRAGMENT_FIN = 8,
  WStype_PING = 9,
  WStype_PONG = 10
};
class JsonDocument;
class JsonVariantConst;
class JsonArrayConst;
class JsonObjectConst;
class DeserializationError;
class WebSocketsClient;

#if !defined(ARDUINO_ARCH_ESP32)
#error "esp_miner.ino targets ESP32 / ESP32-S3 boards."
#endif

#include <Arduino.h>
#include <stdarg.h>
#include <stdlib.h>
#include <Preferences.h>
#include <WiFi.h>
// No third-party libraries: WebSockets, JSON and secp256k1 are implemented
// in this file (see the shims below) on top of the ESP32 Arduino core and
// ESP-IDF (WiFiClient). Nothing to download.
// Application-side JSON cap (receive limit enforced by the in-file WS client).
#define MCX_MAX_JSON_BYTES (96u * 1024u)
// NOTE (produce_block cap, measured, deliberately NOT raised): the block's
// maze_state carries only small per-maze facts (maze_id/minerid/seed/goal
// coords — node.py _build_maze_state), never the maze grid, so block size
// scales with tx count / attestation, not maze dim. Raising the cap is
// unsafe: handleProduceBlock() mallocs len*6+32768 for its arena, so a
// 96 KiB frame already needs ~618 KiB — past the ESP32 heap. Frames above
// the cap are rejected and logged; signing bigger blocks would need a
// streaming canonical hash, which is out of scope for this fix.

// In-file WebSockets client frame cap (see the shim below). Frames above
// MCX_MAX_JSON_BYTES are rejected by handleMessage anyway.
#define WEBSOCKETS_MAX_DATA_SIZE (256u * 1024u)
#if defined(WEBSOCKETS_MAX_DATA_SIZE) && WEBSOCKETS_MAX_DATA_SIZE < (24u * 24u * 24u * 2u + 4096u)
#warning "WebSockets receive limit may reject MAX_MAZE_DIM=24 frames; see RX-cap comment above."
#endif
#include <LittleFS.h>
#include <time.h>
// local patch (stack): the Arduino loop task only gets 8 KB. The registration frame is handled as
// loop() -> WebSocketsClient -> handleMessage() (a 3.6 KB frame) -> maze root check -> keccak256
// -> keccakf(), and the tick interrupt's own frame on top of that went through the stack canary:
// "Stack canary watchpoint triggered (loopTask)" on every boot, i.e. a reboot loop. 12 KB gives
// ~4 KB of headroom for 4 KB of heap; the HB line prints the real minimum (stk=).
#define MCX_LOOP_STACK_BYTES (12u * 1024u)
static_assert(MCX_LOOP_STACK_BYTES >= 12288u, "loopTask stack too small for the maze_init path");
// No mbedtls includes: Arduino-ESP32 4.0 / Wokwi removed the legacy
// mbedtls/* crypto headers. SHA-256/SHA-1/base64/secp256k1 are
// implemented in-file below (see self-contained crypto section).
#include <esp_heap_caps.h>
// The task-watchdog API exists in both Arduino-ESP32 2.x and 3.x. Include its
// header for both; only the configuration/reconfigure API is version-gated.
#include <esp_task_wdt.h>
#if __has_include(<esp_phy_init.h>)
#include <esp_phy_init.h>
#define MCX_HAVE_PHY_ERASE 1
#else
#define MCX_HAVE_PHY_ERASE 0
#endif
#if defined(ESP_ARDUINO_VERSION) && ESP_ARDUINO_VERSION >= ESP_ARDUINO_VERSION_VAL(3, 0, 0)
#include <esp_system.h>
#endif
#if __has_include(<esp_random.h>)
#include <esp_random.h>
#else
#include <esp_system.h>
#endif
// Hardware SHA-256 (ESP32 classic parallel engine) for the memory
// challenge inner hashes; see mcxHwSha256ChallengeInner below. Other
// targets / cores without the header use the software path.
#if defined(CONFIG_IDF_TARGET_ESP32) && __has_include(<sha/sha_parallel_engine.h>)
#include <sha/sha_parallel_engine.h>
#define MCX_HW_SHA256 1
#else
#define MCX_HW_SHA256 0
#endif

// ── Self-contained crypto (Wokwi / Arduino-ESP32 4.0 compatible) ───────────
// Arduino-ESP32 4.0 (ESP-IDF 6.1, Mbed TLS 4.0) removed the legacy
// mbedtls/* crypto headers and APIs this sketch used (sha256, sha1,
// base64, ecp/ecdsa/bignum). Wokwi's Arduino builder tracks that core, so
// the old file fails there with "mbedtls/sha256.h: No such file".
// Everything needed is implemented here in-file instead: SHA-256, SHA-1,
// base64, and secp256k1 ECDSA sign/verify/keygen behind the same uECC_*
// API the rest of the sketch already calls. No third-party library, no
// mbedtls, works on Arduino-ESP32 3.x and 4.x alike.
// Semantics preserved: private key 32 bytes, public key 64 bytes (X||Y),
// signature 64 bytes (r||s big-endian, low-s), uECC_sign/verify/make_key/
// compute_public_key return 1/nonzero on success, 0 on failure.

// SHA-256
struct McxSha256Ctx {
  uint32_t h[8];
  uint64_t len;
  uint8_t buf[64];
  size_t buflen;
};
static const uint32_t kMcxSha256K[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static inline uint32_t mcxRotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void mcxSha256Compress(uint32_t h[8], const uint32_t wIn[16]) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) w[i] = wIn[i];
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = mcxRotr32(w[i-15],7) ^ mcxRotr32(w[i-15],18) ^ (w[i-15] >> 3);
    uint32_t s1 = mcxRotr32(w[i-2],17) ^ mcxRotr32(w[i-2],19) ^ (w[i-2] >> 10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  uint32_t a=h[0],b=h[1],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7],cc=h[2];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = mcxRotr32(e,6) ^ mcxRotr32(e,11) ^ mcxRotr32(e,25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = hh + S1 + ch + kMcxSha256K[i] + w[i];
    uint32_t S0 = mcxRotr32(a,2) ^ mcxRotr32(a,13) ^ mcxRotr32(a,22);
    uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
    uint32_t t2 = S0 + mj;
    hh=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
  }
  h[0]+=a; h[1]+=b; h[2]+=cc; h[3]+=d;
  h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

// Faster compression for the challenge outer hash: fused message
// schedule + rounds unrolled by 8 (state rotation via macro args, no
// per-round state moves, reduced ch/mj). Bit-exact vs
// mcxSha256Compress (host equivalence-tested); ~1.4x fewer emulated
// instructions, which is what Wokwi wall time tracks. The generic
// path above stays for all other hashing.
#define MCX_CHAL_RND(i,a,b,c,d,e,f,g,hh,sched) do { \
  if (sched) { uint32_t x = w[(i)-15], y = w[(i)-2]; \
    w[i] = w[(i)-16] + (mcxRotr32(x,7) ^ mcxRotr32(x,18) ^ (x >> 3)) \
         + w[(i)-7] + (mcxRotr32(y,17) ^ mcxRotr32(y,19) ^ (y >> 10)); } \
  uint32_t S1 = mcxRotr32(e,6) ^ mcxRotr32(e,11) ^ mcxRotr32(e,25); \
  uint32_t ch = (g) ^ ((e) & ((f) ^ (g))); \
  uint32_t t1 = (hh) + S1 + ch + kMcxSha256K[i] + w[i]; \
  uint32_t S0 = mcxRotr32(a,2) ^ mcxRotr32(a,13) ^ mcxRotr32(a,22); \
  uint32_t mj = ((a) & (b)) | (((a) | (b)) & (c)); \
  (d) += t1; (hh) = t1 + S0 + mj; } while (0)
#define MCX_CHAL_R8(i,sched) \
  MCX_CHAL_RND(i+0,a,b,c,d,e,f,g,hh,sched); \
  MCX_CHAL_RND(i+1,hh,a,b,c,d,e,f,g,sched); \
  MCX_CHAL_RND(i+2,g,hh,a,b,c,d,e,f,sched); \
  MCX_CHAL_RND(i+3,f,g,hh,a,b,c,d,e,sched); \
  MCX_CHAL_RND(i+4,e,f,g,hh,a,b,c,d,sched); \
  MCX_CHAL_RND(i+5,d,e,f,g,hh,a,b,c,sched); \
  MCX_CHAL_RND(i+6,c,d,e,f,g,hh,a,b,sched); \
  MCX_CHAL_RND(i+7,b,c,d,e,f,g,hh,a,sched)
static void mcxSha256CompressFast8(uint32_t h[8], const uint32_t wIn[16]) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) w[i] = wIn[i];
  uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
  MCX_CHAL_R8(0,0); MCX_CHAL_R8(8,0);
  for (int i = 16; i < 64; i += 8) { MCX_CHAL_R8(i,1); }
  h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
  h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}
#undef MCX_CHAL_R8
#undef MCX_CHAL_RND

// Hardware inner hash for the memory challenge (ESP32 classic).
// Why not esp_sha()/PSA/esp_sha_block per inner: esp_sha() is
// psa_hash_compute, and the PSA/driver path costs ~800+ emulated
// instructions per one-block hash (dispatch, queue checks, critical
// sections, a __bswapsi2 call per text word) -- in Wokwi that eats
// most of the win. Driving SHA_TEXT/START/LOAD/BUSY directly (the
// same register sequence sha_ll uses) is ~100 instructions.
// Exclusion: esp_sha_try_lock_engine() held for the whole challenge
// (also enables the peripheral clock); other SHA-256 users then fall
// back to software in the driver. esp_sha_lock_memory_block() around
// each inner protects the SHA_TEXT block shared with the SHA-1/384/
// 512 engines on the other core. The outer hash stays software: the
// classic engine has no state write-back, so inner and outer cannot
// both stream on the one SHA-256 engine (whoever locks second falls
// back to software in the driver). Inners are 2/3 of compressions.
// Every challenge probe-verifies HW vs software for counter 0 first;
// any mismatch/timeout falls back to the exact software path.
static bool gMcxChalHwLocked = false;
static void mcxChalHwRelease() {
#if MCX_HW_SHA256
  if (gMcxChalHwLocked) {
    gMcxChalHwLocked = false;
    esp_sha_unlock_engine(SHA2_256);
  }
#endif
}
#if MCX_HW_SHA256
#define MCX_SHA_TEXT     ((volatile uint32_t*)0x3ff03000u)
#define MCX_SHA256_START (*(volatile uint32_t*)0x3ff03090u)
#define MCX_SHA256_LOAD  (*(volatile uint32_t*)0x3ff03098u)
#define MCX_SHA256_BUSY  (*(volatile uint32_t*)0x3ff0309cu)
static bool mcxHwShaWaitIdle() {
  uint32_t spin = 0;
  while (MCX_SHA256_BUSY) {
    if (++spin > 200000u) return false;
  }
  return true;
}
// out = SHA256(seed32 || counter64be) as 8 state words. Caller holds
// the engine lock. Register words are plain big-endian word values.
static bool mcxHwSha256ChallengeInner(const uint32_t seedWords[8],
                                      uint32_t counter, uint32_t out[8]) {
  esp_sha_lock_memory_block();
  bool ok = mcxHwShaWaitIdle();
  if (ok) {
    for (int i = 0; i < 8; i++) MCX_SHA_TEXT[i] = seedWords[i];
    MCX_SHA_TEXT[8] = 0;
    MCX_SHA_TEXT[9] = counter;
    MCX_SHA_TEXT[10] = 0x80000000u;
    MCX_SHA_TEXT[11] = 0; MCX_SHA_TEXT[12] = 0;
    MCX_SHA_TEXT[13] = 0; MCX_SHA_TEXT[14] = 0;
    MCX_SHA_TEXT[15] = 320u;
    MCX_SHA256_START = 1;
    ok = mcxHwShaWaitIdle();
  }
  if (ok) {
    MCX_SHA256_LOAD = 1;
    ok = mcxHwShaWaitIdle();
  }
  if (ok) {
    for (int i = 0; i < 8; i++) {
      uint32_t v = MCX_SHA_TEXT[i];
      if (MCX_SHA_TEXT[i] != v) v = MCX_SHA_TEXT[i];  // DPORT read errata
      out[i] = v;
    }
  }
  esp_sha_unlock_memory_block();
  return ok;
}
#endif
static void mcxSha256Block(McxSha256Ctx* c, const uint8_t* p) {
  uint32_t w[16];
  for (int i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
           ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
  mcxSha256Compress(c->h, w);
}
// Exact fast path for the memory challenge: inner = SHA256(seed32 ||
// counter64be), a fixed 40-byte single block; two inners form one outer
// block. Same bytes/commitment as the generic path, no padding/memcpy
// overhead per hash (Wokwi's emulated CPU needs the headroom to finish
// 8 MiB inside the node's 60 s challenge expiry).
static void mcxSha256ChallengeInner(const uint32_t seedWords[8],
                                    uint32_t counter, uint32_t out[8]) {
  uint32_t w[16] = { seedWords[0], seedWords[1], seedWords[2], seedWords[3],
                     seedWords[4], seedWords[5], seedWords[6], seedWords[7],
                     0, counter, 0x80000000u, 0, 0, 0, 0, 320 };
  out[0]=0x6a09e667u; out[1]=0xbb67ae85u; out[2]=0x3c6ef372u; out[3]=0xa54ff53au;
  out[4]=0x510e527fu; out[5]=0x9b05688cu; out[6]=0x1f83d9abu; out[7]=0x5be0cd19u;
  mcxSha256CompressFast8(out, w);
}
static void mcxSha256ChallengePair(McxSha256Ctx* outer,
                                   const uint32_t seedWords[8],
                                   uint32_t counter) {
  uint32_t w[16];
  mcxSha256ChallengeInner(seedWords, counter, w);
  mcxSha256ChallengeInner(seedWords, counter + 1, w + 8);
  mcxSha256CompressFast8(outer->h, w);
  outer->len += 64;
}
// Probe + lock the HW engine for a challenge. True = HW inner path
// verified against software for counter 0 and engine held locked.
static bool mcxChalHwProbe(const uint32_t seedWords[8]) {
#if MCX_HW_SHA256
  mcxChalHwRelease();
  if (!esp_sha_try_lock_engine(SHA2_256)) return false;
  gMcxChalHwLocked = true;
  uint32_t hw[8], sw[8];
  bool ok = mcxHwSha256ChallengeInner(seedWords, 0, hw);
  if (ok) {
    mcxSha256ChallengeInner(seedWords, 0, sw);
    ok = (memcmp(hw, sw, sizeof(hw)) == 0);
  }
  if (!ok) mcxChalHwRelease();
  return ok;
#else
  (void)seedWords;
  return false;
#endif
}
static void mcxSha256Init(McxSha256Ctx* c) {
  c->h[0]=0x6a09e667u; c->h[1]=0xbb67ae85u; c->h[2]=0x3c6ef372u; c->h[3]=0xa54ff53au;
  c->h[4]=0x510e527fu; c->h[5]=0x9b05688cu; c->h[6]=0x1f83d9abu; c->h[7]=0x5be0cd19u;
  c->len = 0; c->buflen = 0;
}
static void mcxSha256Update(McxSha256Ctx* c, const uint8_t* p, size_t n) {
  if (!p || n == 0) return;
  c->len += n;
  while (n > 0) {
    size_t take = 64 - c->buflen;
    if (take > n) take = n;
    memcpy(c->buf + c->buflen, p, take);
    c->buflen += take; p += take; n -= take;
    if (c->buflen == 64) { mcxSha256Block(c, c->buf); c->buflen = 0; }
  }
}
static void mcxSha256Final(McxSha256Ctx* c, uint8_t out[32]) {
  uint64_t bits = c->len * 8;
  uint8_t pad = 0x80;
  // Feed padding without touching c->len bookkeeping for the length field.
  size_t savedBuflen = c->buflen;
  (void)savedBuflen;
  c->buf[c->buflen++] = pad;
  if (c->buflen > 56) {
    while (c->buflen < 64) c->buf[c->buflen++] = 0;
    mcxSha256Block(c, c->buf);
    c->buflen = 0;
  }
  while (c->buflen < 56) c->buf[c->buflen++] = 0;
  for (int i = 7; i >= 0; i--) c->buf[c->buflen++] = (uint8_t)(bits >> (i * 8));
  mcxSha256Block(c, c->buf);
  for (int i = 0; i < 8; i++) {
    out[i*4]   = (uint8_t)(c->h[i] >> 24);
    out[i*4+1] = (uint8_t)(c->h[i] >> 16);
    out[i*4+2] = (uint8_t)(c->h[i] >> 8);
    out[i*4+3] = (uint8_t)(c->h[i]);
  }
  c->buflen = 0;
}

// SHA-1 (one-shot, WebSocket accept key only)
static bool mcxSha1(const uint8_t* data, size_t len, uint8_t out[20]) {
  if (!data && len) return false;
  uint32_t h[5] = {0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
  uint64_t bits = (uint64_t)len * 8;
  size_t total = ((len + 9 + 63) / 64) * 64;
  for (size_t off = 0; off < total; off += 64) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
      uint32_t v = 0;
      for (int j = 0; j < 4; j++) {
        size_t idx = off + (size_t)i * 4 + (size_t)j;
        uint8_t byte = 0;
        if (idx < len) byte = data[idx];
        else if (idx == len) byte = 0x80;
        else if (idx >= total - 8) byte = (uint8_t)(bits >> ((total - 1 - idx) * 8));
        v = (v << 8) | byte;
      }
      w[i] = v;
    }
    for (int i = 16; i < 80; i++) {
      uint32_t v = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16];
      w[i] = (v << 1) | (v >> 31);
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
    for (int i = 0; i < 80; i++) {
      uint32_t f, k;
      if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999u; }
      else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1u; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
      else             { f = b ^ c ^ d;                   k = 0xCA62C1D6u; }
      uint32_t t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
      e=d; d=c; c=(b<<30)|(b>>2); b=a; a=t;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
  }
  for (int i = 0; i < 5; i++) {
    out[i*4]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
    out[i*4+2]=(uint8_t)(h[i]>>8); out[i*4+3]=(uint8_t)h[i];
  }
  return true;
}

// base64 (mbedtls-compatible call shape: 0 on success, *olen = length)
static int mcxBase64Encode(unsigned char* dst, size_t dlen, size_t* olen,
                           const unsigned char* src, size_t slen) {
  static const char tbl[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t need = ((slen + 2) / 3) * 4;
  if (olen) *olen = need;
  if (!dst || dlen < need) return -1;
  size_t o = 0;
  for (size_t i = 0; i < slen; i += 3) {
    size_t rem = slen - i;
    uint32_t v = (uint32_t)src[i] << 16;
    if (rem > 1) v |= (uint32_t)src[i+1] << 8;
    if (rem > 2) v |= (uint32_t)src[i+2];
    dst[o++] = (unsigned char)tbl[(v >> 18) & 63];
    dst[o++] = (unsigned char)tbl[(v >> 12) & 63];
    dst[o++] = (unsigned char)(rem > 1 ? tbl[(v >> 6) & 63] : '=');
    dst[o++] = (unsigned char)(rem > 2 ? tbl[v & 63] : '=');
  }
  return 0;
}
static int mcxBase64Val(unsigned char ch) {
  if (ch >= 'A' && ch <= 'Z') return ch - 'A';
  if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
  if (ch >= '0' && ch <= '9') return ch - '0' + 52;
  if (ch == '+') return 62;
  if (ch == '/') return 63;
  return -1;
}
static int mcxBase64Decode(unsigned char* dst, size_t dlen, size_t* olen,
                           const unsigned char* src, size_t slen) {
  size_t o = 0;
  int acc = 0, accBits = 0;
  bool padSeen = false;
  for (size_t i = 0; i < slen; i++) {
    unsigned char ch = src[i];
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
    if (ch == '=') { padSeen = true; continue; }
    if (padSeen) return -1;
    int v = mcxBase64Val(ch);
    if (v < 0) return -1;
    acc = (acc << 6) | v;
    accBits += 6;
    if (accBits >= 8) {
      accBits -= 8;
      if (o >= dlen) { if (olen) *olen = o; return -1; }
      dst[o++] = (unsigned char)((acc >> accBits) & 0xFF);
    }
  }
  if (olen) *olen = o;
  return 0;
}

// ── secp256k1 (uECC-compatible API; typedefs at top of file) ──────────────
static const struct uECC_Curve_t kMcxSecp256k1Curve = { 0 };
static inline uECC_Curve uECC_secp256k1(void) { return &kMcxSecp256k1Curve; }
static uECC_RNG_Function gMcxUeccRngFn = NULL;
static void uECC_set_rng(uECC_RNG_Function rng) { gMcxUeccRngFn = rng; }
static int uECC_sign(const uint8_t*, const uint8_t*, unsigned, uint8_t*, uECC_Curve);
static int uECC_verify(const uint8_t*, const uint8_t*, unsigned, const uint8_t*, uECC_Curve);
static int uECC_make_key(uint8_t*, uint8_t*, uECC_Curve);
static int uECC_compute_public_key(const uint8_t*, uint8_t*, uECC_Curve);

static bool mcxCryptoRandom(uint8_t* out, size_t len) {
  if (gMcxUeccRngFn) {
    if (len > 0xFFFFFFFFu) return false;
    return gMcxUeccRngFn(out, (unsigned)len) != 0;
  }
  for (size_t i = 0; i < len; i += 4) {
    uint32_t r = esp_random();
    size_t take = len - i < 4 ? len - i : 4;
    memcpy(out + i, &r, take);
  }
  return true;
}

// 256-bit little-endian limbs (McxFe typedef is at the top of the file
// for Arduino's automatic prototype generation).
static const McxFe kMcxP  = {0xFFFFFC2Fu,0xFFFFFFFEu,0xFFFFFFFFu,0xFFFFFFFFu,
                              0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
// p = 2^256 - 2^32 - 977 ; 2^256 mod p = 2^32 + 977
static const McxFe kMcxCp = {0x000003D1u,0x00000001u,0,0,0,0,0,0};
static const McxFe kMcxN  = {0xD0364141u,0xBFD25E8Cu,0xAF48A03Bu,0xBAAEDCE6u,
                              0xFFFFFFFEu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
// 2^256 mod n = 2^256 - n
static const McxFe kMcxCn = {0x2FC9BEBFu,0x402DA173u,0x50B75FC4u,0x45512319u,
                              0x00000001u,0,0,0};
static const McxFe kMcxGx = {0x16F81798u,0x59F2815Bu,0x2DCE28D9u,0x029BFCDBU,
                              0xCE870B07u,0x55A06295u,0xF9DCBBACu,0x79BE667Eu};
static const McxFe kMcxGy = {0xFB10D4B8u,0x9C47D08Fu,0xA6855419u,0xFD17B448u,
                              0x0E1108A8u,0x5DA4FBFCu,0x26A3C465u,0x483ADA77u};

static void feCopy(McxFe r, const McxFe a) { memcpy(r, a, sizeof(McxFe)); }
static bool feIsZero(const McxFe a) {
  uint32_t v = 0; for (int i = 0; i < 8; i++) v |= a[i]; return v == 0;
}
static int feCmp(const McxFe a, const McxFe b) {
  for (int i = 7; i >= 0; i--) {
    if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return 0;
}
static void feFromBytes(McxFe r, const uint8_t* b) {
  for (int i = 0; i < 8; i++) {
    const uint8_t* p = b + (7 - i) * 4;
    r[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
  }
}
static void feToBytes(const McxFe a, uint8_t* b) {
  for (int i = 0; i < 8; i++) {
    uint8_t* p = b + (7 - i) * 4;
    p[0]=(uint8_t)(a[i]>>24); p[1]=(uint8_t)(a[i]>>16);
    p[2]=(uint8_t)(a[i]>>8);  p[3]=(uint8_t)a[i];
  }
}
// r = a + b (mod m), a,b < m
static void feAddMod(McxFe r, const McxFe a, const McxFe b, const McxFe m) {
  uint64_t carry = 0;
  McxFe t;
  for (int i = 0; i < 8; i++) {
    uint64_t v = (uint64_t)a[i] + b[i] + carry;
    t[i] = (uint32_t)v; carry = v >> 32;
  }
  if (carry || feCmp(t, m) >= 0) {
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
      uint64_t v = (uint64_t)t[i] - m[i] - borrow;
      t[i] = (uint32_t)v; borrow = (v >> 63) & 1;
    }
  }
  feCopy(r, t);
}
// r = a - b (mod m), a,b < m
static void feSubMod(McxFe r, const McxFe a, const McxFe b, const McxFe m) {
  uint64_t borrow = 0;
  McxFe t;
  for (int i = 0; i < 8; i++) {
    uint64_t v = (uint64_t)a[i] - b[i] - borrow;
    t[i] = (uint32_t)v; borrow = (v >> 63) & 1;
  }
  if (borrow) {
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
      uint64_t v = (uint64_t)t[i] + m[i] + carry;
      t[i] = (uint32_t)v; carry = v >> 32;
    }
  }
  feCopy(r, t);
}
// r = a * b (mod m) where 2^256 == c (mod m), c < 2^130. Fold reduction.
static void feMulMod(McxFe r, const McxFe a, const McxFe b,
                     const McxFe m, const McxFe c) {
  uint32_t x[16];
  memset(x, 0, sizeof(x));
  for (int i = 0; i < 8; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 8; j++) {
      uint64_t v = (uint64_t)a[i] * b[j] + x[i+j] + carry;
      x[i+j] = (uint32_t)v; carry = v >> 32;
    }
    x[i+8] = (uint32_t)carry;
  }
  for (int iter = 0; iter < 10; iter++) {
    bool hiZero = true;
    for (int i = 8; i < 16; i++) if (x[i]) { hiZero = false; break; }
    if (hiZero) break;
    uint32_t y[16];
    memset(y, 0, sizeof(y));
    // y = hi * c
    for (int i = 0; i < 8; i++) {
      uint64_t carry = 0;
      for (int j = 0; j < 8; j++) {
        uint64_t v = (uint64_t)x[8+i] * c[j] + y[i+j] + carry;
        y[i+j] = (uint32_t)v; carry = v >> 32;
      }
      y[i+8] = (uint32_t)carry;
    }
    // y += lo
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
      uint64_t v = (uint64_t)y[i] + x[i] + carry;
      y[i] = (uint32_t)v; carry = v >> 32;
    }
    for (int i = 8; carry && i < 16; i++) {
      uint64_t v = (uint64_t)y[i] + carry;
      y[i] = (uint32_t)v; carry = v >> 32;
    }
    memcpy(x, y, sizeof(x));
  }
  McxFe t;
  memcpy(t, x, sizeof(t));
  if (feCmp(t, m) >= 0) feSubMod(t, t, m, m);  // t-m, already < 2m here
  feCopy(r, t);
}
static void feMulP(McxFe r, const McxFe a, const McxFe b) { feMulMod(r, a, b, kMcxP, kMcxCp); }
static void feAddP(McxFe r, const McxFe a, const McxFe b) { feAddMod(r, a, b, kMcxP); }
static void feSubP(McxFe r, const McxFe a, const McxFe b) { feSubMod(r, a, b, kMcxP); }
static void feMulN(McxFe r, const McxFe a, const McxFe b) { feMulMod(r, a, b, kMcxN, kMcxCn); }
static void feAddN(McxFe r, const McxFe a, const McxFe b) { feAddMod(r, a, b, kMcxN); }
// r = a^(m-2) mod m (Fermat), a != 0
static void feInvMod(McxFe r, const McxFe a, const McxFe m, const McxFe c) {
  McxFe exp;
  feCopy(exp, m);
  exp[0] -= 2;  // m is odd and > 2 for both p and n; no borrow past limb 0
  McxFe result = {1,0,0,0,0,0,0,0};
  McxFe base;
  feCopy(base, a);
  for (int i = 0; i < 256; i++) {
    if ((exp[i >> 5] >> (i & 31)) & 1u) feMulMod(result, result, base, m, c);
    if (i != 255) feMulMod(base, base, base, m, c);
  }
  feCopy(r, result);
}
static void feCmov(McxFe r, const McxFe a, uint32_t cond) {
  uint32_t mask = 0u - (cond & 1u);
  for (int i = 0; i < 8; i++) r[i] = (r[i] & ~mask) | (a[i] & mask);
}

struct McxPoint { McxFe x, y, z; };  // Jacobian; z == 0 is infinity
static void pointInf(McxPoint* p) {
  memset(p->x, 0, sizeof(p->x));
  p->y[0] = 1; for (int i = 1; i < 8; i++) p->y[i] = 0;
  memset(p->z, 0, sizeof(p->z));
}
static void pointDouble(McxPoint* r, const McxPoint* p) {
  if (feIsZero(p->z) || feIsZero(p->y)) { pointInf(r); return; }
  McxFe y2, s, m, x3, y3, z3, t;
  feMulP(y2, p->y, p->y);
  feMulP(s, p->x, y2);
  feAddP(s, s, s); feAddP(s, s, s);            // S = 4*x*y^2
  feMulP(m, p->x, p->x);
  feAddP(t, m, m); feAddP(m, t, m);            // M = 3*x^2
  feMulP(x3, m, m);
  feSubP(x3, x3, s); feSubP(x3, x3, s);        // x' = M^2 - 2S
  feMulP(y3, y2, y2);
  feAddP(y3, y3, y3); feAddP(y3, y3, y3); feAddP(y3, y3, y3);  // 8*y^4
  feSubP(t, s, x3);
  feMulP(t, m, t);
  feSubP(y3, t, y3);                           // y' = M*(S-x') - 8*y^4
  feMulP(z3, p->y, p->z);
  feAddP(z3, z3, z3);                          // z' = 2*y*z
  feCopy(r->x, x3); feCopy(r->y, y3); feCopy(r->z, z3);
}
static void pointAdd(McxPoint* r, const McxPoint* p, const McxPoint* q) {
  if (feIsZero(p->z)) { *r = *q; return; }
  if (feIsZero(q->z)) { *r = *p; return; }
  McxFe z1z1, z2z2, u1, u2, s1, s2, h, rr, h2, h3, x3, y3, z3, t;
  feMulP(z1z1, p->z, p->z);
  feMulP(z2z2, q->z, q->z);
  feMulP(u1, p->x, z2z2);
  feMulP(u2, q->x, z1z1);
  feMulP(s1, p->y, q->z); feMulP(s1, s1, z2z2);
  feMulP(s2, q->y, p->z); feMulP(s2, s2, z1z1);
  if (feCmp(u1, u2) == 0) {
    if (feCmp(s1, s2) != 0) { pointInf(r); return; }
    pointDouble(r, p);
    return;
  }
  feSubP(h, u2, u1);
  feSubP(rr, s2, s1);
  feAddP(rr, rr, rr);                          // r = 2*(s2-s1)
  feAddP(t, h, h);
  feMulP(h2, t, t);                            // (2h)^2
  feMulP(h3, h, h2);                           // h*(2h)^2
  feMulP(x3, rr, rr);
  feSubP(x3, x3, h3);
  feMulP(t, u1, h2);
  feSubP(x3, x3, t); feSubP(x3, x3, t);        // x3 = r^2 - h3 - 2*u1*h2
  feMulP(t, u1, h2);
  feSubP(t, t, x3);
  feMulP(y3, rr, t);
  feMulP(t, s1, h3);
  feAddP(t, t, t);
  feSubP(y3, y3, t);                           // y3 = r*(u1*h2-x3) - 2*s1*h3
  feAddP(t, p->z, q->z);
  feMulP(z3, t, t);
  feSubP(z3, z3, z1z1); feSubP(z3, z3, z2z2);
  feMulP(z3, z3, h);                           // z3 = ((z1+z2)^2-z1^2-z2^2)*h
  feCopy(r->x, x3); feCopy(r->y, y3); feCopy(r->z, z3);
}
// r = k * (ax, ay), k in [0, n). Double-and-add-always.
static void pointMul(McxPoint* r, const McxFe k, const McxFe ax, const McxFe ay) {
  McxPoint acc, base, tmp;
  pointInf(&acc);
  feCopy(base.x, ax); feCopy(base.y, ay);
  memset(base.z, 0, sizeof(base.z)); base.z[0] = 1;
  for (int i = 255; i >= 0; i--) {
    pointDouble(&tmp, &acc);
    acc = tmp;
    pointAdd(&tmp, &acc, &base);
    uint32_t bit = (k[i >> 5] >> (i & 31)) & 1u;
    feCmov(acc.x, tmp.x, bit);
    feCmov(acc.y, tmp.y, bit);
    feCmov(acc.z, tmp.z, bit);
  }
  *r = acc;
}
static bool pointToAffine(const McxPoint* p, McxFe ax, McxFe ay) {
  if (feIsZero(p->z)) return false;
  McxFe zi, zi2, zi3;
  feInvMod(zi, p->z, kMcxP, kMcxCp);
  feMulP(zi2, zi, zi);
  feMulP(zi3, zi2, zi);
  feMulP(ax, p->x, zi2);
  feMulP(ay, p->y, zi3);
  return true;
}
static bool scalarValid(const McxFe d) {
  return !feIsZero(d) && feCmp(d, kMcxN) < 0;
}
static bool randomScalar(McxFe d) {
  for (int tries = 0; tries < 64; tries++) {
    uint8_t buf[32];
    if (!mcxCryptoRandom(buf, sizeof(buf))) return false;
    feFromBytes(d, buf);
    if (scalarValid(d)) return true;
  }
  return false;
}
static void hashToScalar(McxFe z, const uint8_t* hash, unsigned hash_size) {
  uint8_t buf[32];
  memset(buf, 0, sizeof(buf));
  unsigned take = hash_size < 32 ? hash_size : 32;
  memcpy(buf + (32 - take), hash, take);
  feFromBytes(z, buf);
  if (feCmp(z, kMcxN) >= 0) feSubMod(z, z, kMcxN, kMcxN);
}

static int uECC_sign(const uint8_t* private_key, const uint8_t* message_hash,
                     unsigned hash_size, uint8_t* signature, uECC_Curve /*curve*/) {
  if (!private_key || !message_hash || !signature || hash_size == 0) return 0;
  McxFe d, z;
  feFromBytes(d, private_key);
  if (!scalarValid(d)) return 0;
  hashToScalar(z, message_hash, hash_size);
  for (int tries = 0; tries < 64; tries++) {
    McxFe k, r, s, t;
    if (!randomScalar(k)) return 0;
    McxPoint rp;
    pointMul(&rp, k, kMcxGx, kMcxGy);
    McxFe rx, ry;
    if (!pointToAffine(&rp, rx, ry)) continue;
    feCopy(r, rx);
    if (feCmp(r, kMcxN) >= 0) feSubMod(r, r, kMcxN, kMcxN);
    if (feIsZero(r)) continue;
    feMulN(t, r, d);
    feAddN(t, t, z);
    McxFe kinv;
    feInvMod(kinv, k, kMcxN, kMcxCn);
    feMulN(s, kinv, t);
    if (feIsZero(s)) continue;
    // low-s (canonical form the PC miner / node signer produces)
    McxFe halfN;
    feCopy(halfN, kMcxN);
    for (int i = 0; i < 8; i++) {
      uint32_t carryIn = (i < 7) ? (halfN[i+1] & 1u) << 31 : 0;
      halfN[i] = (halfN[i] >> 1) | carryIn;
    }
    if (feCmp(s, halfN) > 0) feSubMod(s, kMcxN, s, kMcxN);
    feToBytes(r, signature);
    feToBytes(s, signature + 32);
    return 1;
  }
  return 0;
}
static int uECC_verify(const uint8_t* public_key, const uint8_t* message_hash,
                       unsigned hash_size, const uint8_t* signature,
                       uECC_Curve /*curve*/) {
  if (!public_key || !message_hash || !signature || hash_size == 0) return 0;
  McxFe qx, qy, r, s, z;
  feFromBytes(qx, public_key);
  feFromBytes(qy, public_key + 32);
  feFromBytes(r, signature);
  feFromBytes(s, signature + 32);
  if (feCmp(qx, kMcxP) >= 0 || feCmp(qy, kMcxP) >= 0) return 0;
  if (!scalarValid(r) || !scalarValid(s)) return 0;
  // Q on curve: y^2 == x^3 + 7 (mod p)
  McxFe lhs, rhs, t;
  feMulP(lhs, qy, qy);
  feMulP(rhs, qx, qx); feMulP(rhs, rhs, qx);
  memset(t, 0, sizeof(t)); t[0] = 7;
  feAddP(rhs, rhs, t);
  if (feCmp(lhs, rhs) != 0) return 0;
  hashToScalar(z, message_hash, hash_size);
  McxFe w, u1, u2;
  feInvMod(w, s, kMcxN, kMcxCn);
  feMulN(u1, z, w);
  feMulN(u2, r, w);
  McxPoint p1, p2, sum;
  pointMul(&p1, u1, kMcxGx, kMcxGy);
  pointMul(&p2, u2, qx, qy);
  pointAdd(&sum, &p1, &p2);
  McxFe ax, ay;
  if (!pointToAffine(&sum, ax, ay)) return 0;
  if (feCmp(ax, kMcxN) >= 0) feSubMod(ax, ax, kMcxN, kMcxN);
  return feCmp(ax, r) == 0 ? 1 : 0;
}
static int uECC_make_key(uint8_t* public_key, uint8_t* private_key,
                         uECC_Curve /*curve*/) {
  if (!public_key || !private_key) return 0;
  McxFe d;
  if (!randomScalar(d)) return 0;
  feToBytes(d, private_key);
  return uECC_compute_public_key(private_key, public_key, NULL);
}
static int uECC_compute_public_key(const uint8_t* private_key, uint8_t* public_key,
                                   uECC_Curve /*curve*/) {
  if (!private_key || !public_key) return 0;
  McxFe d;
  feFromBytes(d, private_key);
  if (!scalarValid(d)) return 0;
  McxPoint p;
  pointMul(&p, d, kMcxGx, kMcxGy);
  McxFe ax, ay;
  if (!pointToAffine(&p, ax, ay)) return 0;
  feToBytes(ax, public_key);
  feToBytes(ay, public_key + 32);
  return 1;
}

// ── WebSockets client shim (WiFiClient; RFC 6455) ───────────────────────────
// Drop-in replacement for the Links2004 WebSocketsClient API this sketch
// uses, backed by WiFiClient. No third-party library needed.
//   begin(host, port, url) / onEvent(cb) / setReconnectInterval(ms) / loop()
//   sendTXT(data, len) / disconnect()
// Semantics kept from the library: begin() is called exactly once (by
// wsEnsureBegun); disconnect() drops the socket and the client redials by
// itself after the reconnect interval — begin() is never called again.
// Client frames are masked (RFC 6455; the node rejects unmasked frames).
// Server frames are unmasked; 16-bit and 64-bit lengths, fragmented
// messages (continuation frames) and ping->pong are handled. The receive
// buffer grows up to WS_MAX_MSG_BYTES (512 KiB); a larger frame is a
// protocol error and drops the connection (the app reconnects).

#define WS_MAX_MSG_BYTES (512u * 1024u)
#define WS_CONNECT_TIMEOUT_MS 5000
#define WS_HANDSHAKE_TIMEOUT_MS 5000

// WDT fix (2026-12-21 TASK_WDT at 133s, CPU0 wifi / CPU1 IDLE1 = loopTask
// blocked, not spinning): loop() fed the watchdog only at its top, so any
// single blocking call >30s (socket write to a slow node, produce_block
// parse/emit/send, WiFi/DNS calls) rebooted the board. Feed inside every
// long/blocking path below and bound the ones that can wait on the peer.
// Safe before mcxWdtInit(): reset on an unsubscribed task just errors.
static inline void mcxWdtFeed() { esp_task_wdt_reset(); }
static char mcxLowerCh(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static const char* mcxStrcasestr(const char* hay, const char* needle) {
  size_t nl = strlen(needle);
  if (nl == 0) return hay;
  for (const char* p = hay; *p; p++) {
    size_t i = 0;
    while (i < nl && p[i] && mcxLowerCh(p[i]) == mcxLowerCh(needle[i])) i++;
    if (i == nl) return p;
  }
  return NULL;
}

class WebSocketsClient {
 public:
  typedef void (*WsEventCb)(WStype_t type, uint8_t* payload, size_t len);

  WebSocketsClient()
    : _cb(NULL), _reconnectMs(3000), _begun(false), _connected(false),
      _nextConnectMs(0), _port(0), _rxState(RX_HDR), _rxNeed(2), _rxGot(0),
      _fin(false), _opcode(0), _fragLen(0), _fragGot(0),
      _msgOpcode(0), _msg(NULL), _msgLen(0), _msgCap(0) {
    _host[0] = 0;
    _url[0] = 0;
  }

  // local patch (diagnostics): receive-pump state for the heartbeat line.
  int dbgRxState() const { return (int)_rxState; }
  unsigned dbgFragLen() const { return (unsigned)_fragLen; }
  unsigned dbgFragGot() const { return (unsigned)_fragGot; }
  int dbgAvail() { return _client.available(); }

  void begin(const char* host, uint16_t port, const char* url) {
    if (host) {
      strncpy(_host, host, sizeof(_host) - 1);
      _host[sizeof(_host) - 1] = 0;
    }
    _port = port;
    if (url) {
      strncpy(_url, url, sizeof(_url) - 1);
      _url[sizeof(_url) - 1] = 0;
    }
    _begun = true;
    _nextConnectMs = millis();  // dial on the next loop()
  }

  void onEvent(WsEventCb cb) { _cb = cb; }

  void setReconnectInterval(uint32_t ms) { _reconnectMs = ms; }

  void loop() {
    if (!_begun) return;
    if (!_connected) {
      if ((int32_t)(millis() - _nextConnectMs) >= 0) _tryConnect();
      return;
    }
    if (!_client.connected()) {
      _onDrop();
      return;
    }
    // Bound total RX work per loop() call: _pumpRx already caps itself at
    // ~250 ms, but re-calling it while data keeps arriving defeated that cap
    // and could starve loop()'s watchdog feed under a frame flood.
    const uint32_t pumpStartMs = millis();
    while (_client.available() > 0) {
      if ((uint32_t)(millis() - pumpStartMs) > 250u) break;
      if (!_pumpRx()) {
        _onDrop();
        return;
      }
      mcxWdtFeed();
    }
  }

  bool sendTXT(uint8_t* data, size_t len) {
    return _sendFrame(0x81, data, len);
  }

  // local patch (block signing): send ONE text frame whose payload is produced in pieces. beginTextFrame()
  // writes the header for `len` payload bytes, writeFrameData() masks and writes each piece, and txLeft()
  // must be 0 at the end. If a write fails the connection is dropped (the frame cannot be resumed).
  bool beginTextFrame(size_t len) { return _beginFrame(0x81, len); }
  bool writeFrameData(const uint8_t* data, size_t n) {
    if (_writeMasked(data, n)) return true;
    _txLeft = 0;
    _onDrop();
    return false;
  }
  size_t txLeft() const { return _txLeft; }

  void disconnect() {
    _client.stop();
    bool was = _connected;
    _connected = false;
    _rxState = RX_HDR;
    _rxGot = 0;
    _msgLen = 0;
    _msgOpcode = 0;
    _nextConnectMs = millis() + _reconnectMs;  // redial after the interval
    if (was && _cb) _cb(WStype_DISCONNECTED, NULL, 0);
  }

 private:
  enum RxState : uint8_t { RX_HDR = 0, RX_EXT = 1, RX_PAYLOAD = 2 };

  WsEventCb _cb;
  uint32_t _reconnectMs;
  bool _begun;
  bool _connected;
  uint32_t _nextConnectMs;
  char _host[64];
  char _url[32];
  uint16_t _port;
  WiFiClient _client;

  // receive state machine
  RxState _rxState;
  size_t _rxNeed;        // bytes still needed for the current header part
  size_t _rxGot;         // bytes already read for the current header part
  uint8_t _rxHdr[10];    // 2 header bytes + up to 8 extended-length bytes
  bool _fin;
  uint8_t _opcode;       // opcode of the frame being read
  uint64_t _fragLen;     // payload length of the frame being read
  uint64_t _fragGot;     // payload bytes read for the frame being read
  uint8_t _ctlBuf[128];  // control-frame payload (ping/pong/close, <=125)
  size_t _ctlLen;

  uint8_t _msgOpcode;    // opcode of the message being reassembled
  uint8_t* _msg;         // growing message buffer (data frames)
  size_t _msgLen;
  size_t _msgCap;

  void _onDrop() {
    _client.stop();
    bool was = _connected;
    _connected = false;
    _rxState = RX_HDR;
    _rxGot = 0;
    _msgLen = 0;
    _msgOpcode = 0;
    _nextConnectMs = millis() + _reconnectMs;
    if (was && _cb) _cb(WStype_DISCONNECTED, NULL, 0);
  }

  void _tryConnect() {
    mcxWdtFeed();
    if (!_client.connect(_host, _port, WS_CONNECT_TIMEOUT_MS)) {
      // Silent retry at the interval: no event, so a down node does not
      // spam the log every 3 s (the watchdog owns stall reporting).
      _nextConnectMs = millis() + _reconnectMs;
      return;
    }
    mcxWdtFeed();
    if (!_doHandshake()) {
      _client.stop();
      if (_cb) _cb(WStype_ERROR, (uint8_t*)"handshake", 9);
      _nextConnectMs = millis() + _reconnectMs;
      return;
    }
    _connected = true;
    _rxState = RX_HDR;
    _rxGot = 0;
    _msgLen = 0;
    _msgOpcode = 0;
    if (_cb) _cb(WStype_CONNECTED, NULL, 0);
  }

  bool _doHandshake() {
    uint8_t keyRaw[16];
    for (int i = 0; i < 16; i += 4) {
      uint32_t r = esp_random();
      memcpy(keyRaw + i, &r, 4);
    }
    char keyB64[25];
    size_t keyLen = 0;
    if (mcxBase64Encode((unsigned char*)keyB64, sizeof(keyB64), &keyLen,
                              keyRaw, 16) != 0) {
      return false;
    }
    keyB64[keyLen] = 0;

    // Expected Sec-WebSocket-Accept: base64(sha1(key + GUID)).
    char acceptSrc[64];
    snprintf(acceptSrc, sizeof(acceptSrc), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", keyB64);
    uint8_t sha1out[20];
    if (!mcxSha1((const uint8_t*)acceptSrc, strlen(acceptSrc), sha1out)) return false;
    char acceptB64[29];
    size_t acceptLen = 0;
    if (mcxBase64Encode((unsigned char*)acceptB64, sizeof(acceptB64),
                              &acceptLen, sha1out, 20) != 0) {
      return false;
    }
    acceptB64[acceptLen] = 0;

    char req[512];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\nHost: %s:%u\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n",
                     _url, _host, (unsigned)_port, keyB64);
    if (n <= 0 || (size_t)n >= sizeof(req)) return false;
    mcxWdtFeed();
    if (_client.write((const uint8_t*)req, (size_t)n) != (size_t)n) return false;
    mcxWdtFeed();

    char resp[4096];
    size_t got = 0;
    resp[0] = 0;
    uint32_t start = millis();
    while (got < sizeof(resp) - 1) {
      int avail = _client.available();
      if (avail > 0) {
        size_t want = sizeof(resp) - 1 - got;
        if ((size_t)avail < want) want = (size_t)avail;
        int rd = _client.read((uint8_t*)resp + got, want);
        if (rd <= 0) break;
        got += (size_t)rd;
        resp[got] = 0;
        if (strstr(resp, "\r\n\r\n") != NULL) break;
      } else if ((int32_t)(millis() - start) > WS_HANDSHAKE_TIMEOUT_MS) {
        return false;
      } else {
        mcxWdtFeed();
        delay(1);
      }
    }
    if (got == 0) return false;
    const char* eol = strstr(resp, "\r\n");
    if (!eol) return false;
    char line[64];
    size_t ll = (size_t)(eol - resp);
    if (ll >= sizeof(line)) ll = sizeof(line) - 1;
    memcpy(line, resp, ll);
    line[ll] = 0;
    if (strncmp(line, "HTTP/", 5) != 0 || strstr(line, " 101 ") == NULL) return false;
    const char* acc = mcxStrcasestr(resp, "Sec-WebSocket-Accept:");
    if (!acc) return false;
    acc += 21;
    while (*acc == ' ' || *acc == '\t') acc++;
    if (strncmp(acc, acceptB64, strlen(acceptB64)) != 0) return false;
    return true;
  }

  size_t _txLeft = 0;      // payload bytes still owed for the frame being written
  size_t _txOff = 0;       // payload bytes already written (mask position)
  uint8_t _txMask[4] = {0, 0, 0, 0};

  bool _sendFrame(uint8_t op, const uint8_t* data, size_t len) {
    return _beginFrame(op, len) && _writeMasked(data, len);
  }

  bool _beginFrame(uint8_t op, size_t len) {
    if (!_connected) return false;
    uint8_t hdr[14];
    size_t hn = 0;
    hdr[hn++] = op;
    if (len < 126) {
      hdr[hn++] = (uint8_t)(0x80 | len);
    } else if (len < 65536) {
      hdr[hn++] = (uint8_t)(0x80 | 126);
      hdr[hn++] = (uint8_t)((len >> 8) & 0xFF);
      hdr[hn++] = (uint8_t)(len & 0xFF);
    } else {
      hdr[hn++] = (uint8_t)(0x80 | 127);
      for (int i = 7; i >= 0; i--) hdr[hn++] = (uint8_t)((len >> (8 * i)) & 0xFF);
    }
    uint32_t r = esp_random();
    memcpy(_txMask, &r, 4);
    memcpy(hdr + hn, _txMask, 4);
    hn += 4;
    _txLeft = 0;
    _txOff = 0;
    mcxWdtFeed();
    if (_client.write(hdr, hn) != hn) return false;
    mcxWdtFeed();
    _txLeft = len;
    return true;
  }

  bool _writeMasked(const uint8_t* data, size_t len) {
    if (len > _txLeft) return false;
    uint8_t chunk[512];      // 512 (was 1024): this also runs deep inside the block-signing stack
    size_t off = 0;
    const uint32_t writeStartMs = millis();
    while (off < len) {
      // A slow/stalled peer makes WiFiClient::write select-wait up to ~10 s
      // per chunk; streamed block_signed has many chunks. Feed per chunk and
      // give up after 10 s total instead of blocking loopTask into TASK_WDT.
      mcxWdtFeed();
      if ((uint32_t)(millis() - writeStartMs) > 10000u) return false;
      size_t n = len - off;
      if (n > sizeof(chunk)) n = sizeof(chunk);
      for (size_t i = 0; i < n; i++) chunk[i] = data[off + i] ^ _txMask[(_txOff + off + i) & 3];
      if (_client.write(chunk, n) != n) return false;
      off += n;
    }
    _txOff += len;
    _txLeft -= len;
    return true;
  }

  bool _msgEnsure(size_t need) {
    if (need + 1 > WS_MAX_MSG_BYTES) return false;  // +1 for the NUL
    if (need + 1 <= _msgCap) return true;
    // local patch: exact size in 4 KB steps. It used to double from 4096, so a 33 KB frame took a
    // 64 KB buffer that was never given back (and the chain of reallocs fragmented the heap).
    size_t nc = (need + 1 + 4095u) & ~(size_t)4095u;
    if (nc > WS_MAX_MSG_BYTES) nc = WS_MAX_MSG_BYTES;
    uint8_t* nb = (uint8_t*)realloc(_msg, nc);
    if (!nb) return false;
    _msg = nb;
    _msgCap = nc;
    return true;
  }

  // Called when one frame's payload is complete. Returns false when the
  // connection must drop (close frame, protocol error).
  bool _onFrame() {
    if (_opcode == 0x9) {  // ping -> pong with the same payload
      _sendFrame(0x8A, _ctlBuf, _ctlLen);
      if (_cb) _cb(WStype_PING, _ctlBuf, _ctlLen);
      return true;
    }
    if (_opcode == 0xA) {  // pong
      if (_cb) _cb(WStype_PONG, _ctlBuf, _ctlLen);
      return true;
    }
    if (_opcode == 0x8) {  // close -> reply close, then drop
      _sendFrame(0x88, NULL, 0);
      return false;
    }
    if (_opcode == 0x1 || _opcode == 0x2) {
      if (!_fin) {
        _msgOpcode = _opcode;  // more fragments coming
        return true;
      }
      _msg[_msgLen] = 0;  // NUL-terminate for convenience (payload itself is len-delimited)
      if (_cb) _cb(_opcode == 0x1 ? WStype_TEXT : WStype_BIN, _msg, _msgLen);
      _msgLen = 0;
      return true;
    }
    if (_opcode == 0x0) {  // continuation
      if (!_fin) return true;
      _msg[_msgLen] = 0;
      if (_cb) _cb(_msgOpcode == 0x1 ? WStype_TEXT : WStype_BIN, _msg, _msgLen);
      _msgLen = 0;
      _msgOpcode = 0;
      return true;
    }
    return false;  // reserved opcode
  }

  bool _pumpRx() {
    // local patch: never keep the main loop for more than ~250 ms in one call. loop() feeds the
    // task watchdog; a task-WDT reset was seen with the main task inside this function.
    const uint32_t pumpStartMs = millis();
    while (_client.available() > 0) {
      if ((uint32_t)(millis() - pumpStartMs) > 250u) return true;
      if (_rxState == RX_HDR) {
        while (_rxGot < 2 && _client.available() > 0) {
          int c = _client.read();
          if (c < 0) return true;
          _rxHdr[_rxGot++] = (uint8_t)c;
        }
        if (_rxGot < 2) return true;
        _fin = (_rxHdr[0] & 0x80) != 0;
        _opcode = _rxHdr[0] & 0x0F;
        if (_rxHdr[1] & 0x80) return false;  // server must not mask
        if (_opcode >= 0x3 && _opcode <= 0x7) return false;  // reserved opcode
        if ((_opcode == 0x1 || _opcode == 0x2) && _msgOpcode != 0) return false;  // new data frame mid-fragment
        if (_opcode == 0x0 && _msgOpcode == 0) return false;  // continuation with no message in progress
        uint8_t l7 = _rxHdr[1] & 0x7F;
        bool ctl = (_opcode == 0x8 || _opcode == 0x9 || _opcode == 0xA);
        if (ctl && (!_fin || l7 > 125)) return false;  // control frames: unfragmented, <=125
        if (ctl) _ctlLen = 0;
        else if (_opcode != 0x0) _msgLen = 0;  // new data message (continuation keeps appending)
        if (l7 < 126) {
          _fragLen = l7;
          _rxState = RX_PAYLOAD;
          _fragGot = 0;
        } else if (l7 == 126) {
          _rxState = RX_EXT;
          _rxNeed = 2;
          _rxGot = 0;
        } else {
          _rxState = RX_EXT;
          _rxNeed = 8;
          _rxGot = 0;
        }
      } else if (_rxState == RX_EXT) {
        while (_rxGot < _rxNeed && _client.available() > 0) {
          int c = _client.read();
          if (c < 0) return true;
          _rxHdr[2 + _rxGot++] = (uint8_t)c;
        }
        if (_rxGot < _rxNeed) return true;
        uint64_t v = 0;
        for (size_t i = 0; i < _rxNeed; i++) v = (v << 8) | _rxHdr[2 + i];
        if (_rxNeed == 2 && v < 126) return false;  // non-minimal length
        if (_rxNeed == 8 && v < 65536) return false;
        if (v > WS_MAX_MSG_BYTES) return false;  // frame too big
        _fragLen = v;
        _rxState = RX_PAYLOAD;
        _fragGot = 0;
        // local patch (diagnostics): note every large DATA frame at transport level, so a
        // produce_block that never reaches handleMessage can still be seen here.
        if (v >= 12288 && (_opcode == 0x1 || _opcode == 0x2 || _opcode == 0x0))
          Serial.printf("[%8lu][MCX-WSX] data frame len=%u fin=%d heap=%u largest=%u\r\n",
                        (unsigned long)millis(), (unsigned)v, (int)_fin,
                        (unsigned)ESP.getFreeHeap(),
                        (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
      } else {  // RX_PAYLOAD
        bool ctl = (_opcode == 0x8 || _opcode == 0x9 || _opcode == 0xA);
        size_t want = (size_t)(_fragLen - _fragGot);
        size_t avail = (size_t)_client.available();
        size_t take = want < avail ? want : avail;
        if (want == 0) {
          // local patch: zero-length frame (an empty ping/pong/close or an empty text frame).
          // There is nothing to read, and read(buf, 0) returns 0, which the branches below take
          // for "no data yet" and return without ever reaching the completion check: the receive
          // side then stays stuck in RX_PAYLOAD forever and no later frame is read.
          if (!ctl && !_msgEnsure(_msgLen)) return false;  // _onFrame() writes the NUL terminator
        } else if (ctl) {
          if (_ctlLen + take > sizeof(_ctlBuf)) return false;
          int rd = _client.read(_ctlBuf + _ctlLen, take);
          if (rd <= 0) return true;
          _ctlLen += (size_t)rd;
          _fragGot += (size_t)rd;
        } else {
          if (!_msgEnsure(_msgLen + want)) {
            Serial.printf("[%8lu][MCX-WSX] rx buffer alloc FAILED need=%u heap=%u largest=%u -> dropping connection\r\n",
                          (unsigned long)millis(), (unsigned)(_msgLen + want),
                          (unsigned)ESP.getFreeHeap(),
                          (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
            return false;
          }   // local patch: the whole rest of this frame in ONE exact-size step (was: grow with every chunk)
          int rd = _client.read(_msg + _msgLen, take);
          if (rd <= 0) return true;
          _msgLen += (size_t)rd;
          _fragGot += (size_t)rd;
        }
        if (_fragGot >= _fragLen) {
          if (!_onFrame()) return false;
          _rxState = RX_HDR;
          _rxGot = 0;
        }
      }
    }
    return true;
  }
};

// MiniJSON structures are required by the block-signing parser even when the optional
// local-language model is disabled. Keep these definitions unconditional.
enum MjType : uint8_t { MJ_NULL = 0, MJ_BOOL = 1, MJ_NUM = 2, MJ_STR = 3, MJ_ARR = 4, MJ_OBJ = 5,
                        MJ_RAW = 6 /* lazily parsed container: span kept in num.s/num.len */ };

struct Mj;
struct MjKV { const char* k; uint32_t kl; Mj* v; };

struct Mj {
  uint8_t t;
  union {
    bool b;
    struct { const char* s; uint32_t len; } num;   // slice of input
    struct { char* s; uint32_t len; } str;         // decoded, arena-owned
    struct { Mj** it; uint32_t n; } arr;
    struct { MjKV* kv; uint32_t n; } obj;
  };
};

// local patch (NoMemory fix): an Arena may grow in separate chunks instead of one contiguous block.
#define MCX_ARENA_HEAP_RESERVE (40u * 1024u)
struct ArenaChunk { ArenaChunk* next; uint32_t pad; };
#define MCX_ARENA_HDR   ((sizeof(ArenaChunk) + 7u) & ~(size_t)7u)
#define MCX_ARENA_CHUNK 4096u
struct Arena {
  uint8_t* base; size_t cap; size_t used;       // current block (the only block unless grow)
  bool full = false;                            // an allocation did not fit
  bool grow = false;                            // chunked mode (JsonDocument)
  ArenaChunk* chunks = NULL; size_t total = 0; size_t budget = 0;
  size_t reserve = MCX_ARENA_HEAP_RESERVE;      // heap that must stay free after a new chunk
};

struct MjParser {
  const char* p, * end;
  Arena* a;
  bool fail;
  bool zc = false;   // local patch: strings without escapes point into the input instead of being copied
  uint32_t lazyMin = 0, lazyMax = 0;   // local patch: at depth>=2 a container spanning [lazyMin,lazyMax) bytes is kept as raw text
};

struct OutBuf { char* p; size_t cap; size_t len; bool fail; void (*sink)(void*, const char*, size_t) = NULL; void* sinkCtx = NULL; };   // local patch: sink = flush full buffer to a consumer (streaming hash)


#if AI_USE_LLM
#define MCX_HAVE_LLM 1
#if AI_LLM_INT8
#define LLM_INT8_ACT 1
#endif
// --- Embedded project-local header: llm.h ---
#ifndef LLM_H
#define LLM_H
#include <stdint.h>
#include <math.h>
#include <string.h>

#define LLM_MAGIC 0x00454C50u        /* "PLE\0" */
#define LLM_FORMAT_VERSION 1u
#define LLM_FLAG_TIED_HEAD 1u        /* head is the token embedding */
#define LLM_FLAGS_KNOWN LLM_FLAG_TIED_HEAD
#define LLM_HEADER_BYTES 56u         /* version 1 */
#define LLM_HEADER_MAX 4096u         /* sanity bound on a future header */
#define LLM_MAX_LAYERS 32            /* fixed per-layer arrays below */
#define RMS_EPS 1e-6f
#define LLM_Q8_MAX_INPUT 4096


typedef struct Cfg {
  int vocab, dim, n_layers, n_heads, ffn, ple_dim, seq_len, group;
  float rope_theta;
} Cfg;

// A group-wise int4 tensor viewed in place: ragged packed nibbles (row-aligned
// to a byte) + fp16 group scales. Per-tensor group. No padding.
typedef struct QT {
  const uint8_t  *codes;   // rows*row_bytes, nibble = value+8, row_bytes=ceil(cols/2)
  const uint8_t *scales;   // rows*n_groups fp16, byte-addressed (asset is tightly packed)
  int rows, cols, group, n_groups, row_bytes;
  /* Optional int8 staging: nibbles unpacked and group scales converted once, so
   * each matvec skips both. Numerics are unchanged - same codes, same scales,
   * same group sums. NULL selects the int4 path. */
  const int8_t *w8;        // rows*cols, values -7..7
  const float  *scale8;    // rows*n_groups, half2float'd once
} QT;

// IEEE half -> float.
static inline float half2float(uint16_t h) {
  uint32_t sign = (uint32_t)(h & 0x8000) << 16;
  uint32_t exp = (h >> 10) & 0x1F, man = h & 0x3FF, f;
  if (exp == 0) {
    if (man == 0) f = sign;
    else {
      exp = 127 - 15 + 1;
      while (!(man & 0x400)) { man <<= 1; exp--; }
      man &= 0x3FF; f = sign | (exp << 23) | (man << 13);
    }
  } else if (exp == 0x1F) {
    f = sign | 0x7F800000u | (man << 13);
  } else {
    f = sign | ((exp - 15 + 127) << 23) | (man << 13);
  }
  float out; memcpy(&out, &f, 4); return out;
}

typedef struct Model {
  Cfg c;
  QT tok_emb;             // [V, D]  input embedding
  QT out_head;            // [Vout, D]; first Vout rows of tok_emb when tied
  int out_vocab;          // logits produced per step
  QT ple_model_proj;      // [L*P, D]
  const float *ple_proj_norm; // [P]
  QT ple_table;           // [V, L*P]
  const float *attn_norm[LLM_MAX_LAYERS]; // [D]
  QT qkv[LLM_MAX_LAYERS];             // [3D, D]
  QT attn_proj[LLM_MAX_LAYERS];       // [D, D]
  const float *ffn_norm[LLM_MAX_LAYERS];  // [D]
  QT gate[LLM_MAX_LAYERS], up[LLM_MAX_LAYERS], down[LLM_MAX_LAYERS];
  QT ple_gate[LLM_MAX_LAYERS];        // [P, D]
  QT ple_proj[LLM_MAX_LAYERS];        // [D, P]
  const float *ple_norm[LLM_MAX_LAYERS];  // [D]
  const float *out_norm;      // [D]
  size_t image_bytes;     // bytes consumed by the image, which is smaller than
                          // the flash partition holding it

  // Optional platform overrides; NULL uses MATVEC. Separate hooks because a
  // tied 32,768-row head and a 66-row FFN matrix have different cost profiles.
  void (*head_matvec)(const QT *, const float *, float *);
  void (*layer_matvec)(const QT *, const float *, float *);
} Model;

// Size-checked little-endian readers. Model files can be truncated or corrupt;
// never trust a tensor's dimensions or group size before checking the image end.
static uint32_t llm_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int32_t llm_rd_i32(const uint8_t *p) { return (int32_t)llm_rd_u32(p); }
static bool llm_has_bytes(const uint8_t *p, const uint8_t *end, size_t n) {
  return p && end && p <= end && n <= (size_t)(end - p);
}
static bool llm_mul_size(size_t a, size_t b, size_t *out) {
  if (!out || (a != 0 && b > SIZE_MAX / a)) return false;
  *out = a * b;
  return true;
}
static const uint8_t *bind_q(const uint8_t *p, const uint8_t *end,
                             QT *t, int rows, int cols) {
  if (!t || rows <= 0 || cols <= 0 || !llm_has_bytes(p, end, 4)) return NULL;
  int32_t group = llm_rd_i32(p);
  p += 4;
  if (group <= 0 || group > 4096) return NULL;
  size_t n_groups = ((size_t)cols + (size_t)group - 1u) / (size_t)group;
  size_t row_bytes = ((size_t)cols + 1u) / 2u;
  size_t codes_bytes, scale_count, scales_bytes, total;
  if (!llm_mul_size((size_t)rows, row_bytes, &codes_bytes) ||
      !llm_mul_size((size_t)rows, n_groups, &scale_count) ||
      !llm_mul_size(scale_count, sizeof(uint16_t), &scales_bytes) ||
      codes_bytes > SIZE_MAX - scales_bytes) return NULL;
  total = codes_bytes + scales_bytes;
  if (!llm_has_bytes(p, end, total)) return NULL;
  t->rows = rows; t->cols = cols; t->group = group;
  t->n_groups = (int)n_groups; t->row_bytes = (int)row_bytes;
  t->codes = p; p += codes_bytes;
  t->scales = p; p += scales_bytes;
  t->w8 = NULL; t->scale8 = NULL;
  return p;
}
static const uint8_t *bind_f(const uint8_t *p, const uint8_t *end,
                             const float **t, int n) {
  size_t bytes;
  if (!t || n <= 0 || !llm_mul_size((size_t)n, sizeof(float), &bytes) ||
      !llm_has_bytes(p, end, bytes)) return NULL;
  *t = (const float *)p;
  return p + bytes;
}


// The packed model format adds no alignment padding before FP16 scale arrays.
// Read scale words via memcpy so odd-offset assets remain defined on Xtensa and
// other targets that do not permit unaligned uint16_t loads.
static inline uint16_t qt_scale_bits(const QT *t, size_t index) {
  uint16_t h = 0;
  memcpy(&h, t->scales + index * sizeof(h), sizeof(h));
  return h;
}
static inline float qt_scale_value(const QT *t, size_t index) {
  return half2float(qt_scale_bits(t, index));
}

// Dequantize row r of a quant tensor into out[cols].
static inline void deq_row(const QT *t, int r, float *out) {
  const uint8_t *row = t->codes + (size_t)r * t->row_bytes;
  for (int gi = 0; gi < t->n_groups; gi++) {
    int begin = gi * t->group;
    int end = begin + t->group;
    if (end > t->cols) end = t->cols;
    float scale = qt_scale_value(t, (size_t)r * (size_t)t->n_groups + (size_t)gi);
    int j = begin;
    if ((j & 1) && j < end) {
      out[j] = (float)((row[j >> 1] >> 4) - 8) * scale;
      j++;
    }
    for (; j + 1 < end; j += 2) {
      uint8_t byte = row[j >> 1];
      out[j] = (float)((byte & 0xF) - 8) * scale;
      out[j + 1] = (float)((byte >> 4) - 8) * scale;
    }
    if (j < end) {
      uint8_t byte = row[j >> 1];
      int code = (j & 1) ? (byte >> 4) : (byte & 0xF);
      out[j] = (float)(code - 8) * scale;
    }
  }
}

// y[row_begin:row_end] = W * x for a quant tensor W. Keeping the row range
// explicit lets platforms parallelize the large output head without changing
// any individual dot product.
static inline void matvec_q_range(const QT *t, const float *x, float *y,
                                  int row_begin, int row_end) {
  for (int r = row_begin; r < row_end; r++) {
    const uint8_t *row = t->codes + (size_t)r * t->row_bytes;
    float acc = 0.f;
    for (int gi = 0; gi < t->n_groups; gi++) {
      int begin = gi * t->group;
      int end = begin + t->group;
      if (end > t->cols) end = t->cols;
      float scale = qt_scale_value(t, (size_t)r * (size_t)t->n_groups + (size_t)gi);
      float group_acc = 0.f;
      int j = begin;
      if ((j & 1) && j < end) {
        group_acc += (float)((row[j >> 1] >> 4) - 8) * x[j];
        j++;
      }
      for (; j + 1 < end; j += 2) {
        uint8_t byte = row[j >> 1];
        group_acc += (float)((byte & 0xF) - 8) * x[j];
        group_acc += (float)((byte >> 4) - 8) * x[j + 1];
      }
      if (j < end) {
        uint8_t byte = row[j >> 1];
        int code = (j & 1) ? (byte >> 4) : (byte & 0xF);
        group_acc += (float)(code - 8) * x[j];
      }
      acc += group_acc * scale;
    }
    y[r] = acc;
  }
}

// y[rows] = W * x[cols], W a quant tensor [rows, cols].
static inline void matvec_q(const QT *t, const float *x, float *y) {
  matvec_q_range(t, x, y, 0, t->rows);
}

// ---- int8-activation path ---------------------------------------------------
// Quantize x to int8 once per call, then per output row do int8*int8 -> int32
// group dot products, scaled by (x_scale * group_scale). The only approximation
// against matvec_q is the int8 activations. Split into quantize + ranged-dot so
// a parallel caller can quantize once and let both cores read the result.
static inline void quantize_act(const float *x, int n, int8_t *xq, float *x_scale) {
  float xmax = 1e-8f;
  for (int j = 0; j < n; j++) { float a = fabsf(x[j]); if (a > xmax) xmax = a; }
  float inv = 127.f / xmax;
  for (int j = 0; j < n; j++) {
    int q = (int)lrintf(x[j] * inv);
    xq[j] = (int8_t)(q > 127 ? 127 : (q < -127 ? -127 : q));
  }
  *x_scale = xmax / 127.f;
}

static inline void matvec_q8_range(const QT *t, const int8_t *xq, float x_scale,
                            float *y, int row_begin, int row_end) {
  for (int r = row_begin; r < row_end; r++) {
    const uint8_t *row = t->codes + (size_t)r * t->row_bytes;
    float acc = 0.f;
    for (int gi = 0; gi < t->n_groups; gi++) {
      int begin = gi * t->group, end = begin + t->group;
      if (end > t->cols) end = t->cols;
      int32_t g = 0;                       // group accumulator
      for (int j = begin; j < end; j++) {
        uint8_t byte = row[j >> 1];
        int code = (j & 1) ? (byte >> 4) : (byte & 0xF);
        g += (code - 8) * (int)xq[j];
      }
      acc += (float)g * qt_scale_value(t, (size_t)r * (size_t)t->n_groups + (size_t)gi);
    }
    y[r] = acc * x_scale;
  }
}

/* Scalar int8 dot product. */
static inline int32_t llm_dot_i8(const int8_t *a, const int8_t *b, int n) {
  int32_t acc = 0;
  for (int i = 0; i < n; i++) acc += (int32_t)a[i] * (int32_t)b[i];
  return acc;
}

/* Same arithmetic as matvec_q8_range, reading pre-unpacked int8 weights.
 *
 * Keep out of line on ESP32-S3: with Arduino ESP32 3.3.10 at -O3, inlining
 * regressed inference from 95.0 to 155.2 ms/token. */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void matvec_i8_range(const QT *t, const int8_t *xq, float x_scale,
                            float *y, int row_begin, int row_end) {
  int g = t->group, ng = t->n_groups, cols = t->cols;
  for (int r = row_begin; r < row_end; r++) {
    const int8_t *w = t->w8 + (size_t)r * cols;
    const float *sc = t->scale8 + (size_t)r * ng;
    float acc = 0.f;
    for (int gi = 0; gi < ng; gi++) {
      int begin = gi * g, end = begin + g;
      if (end > cols) end = cols;
      acc += (float)llm_dot_i8(w + begin, xq + begin, end - begin) * sc[gi];
    }
    y[r] = acc * x_scale;
  }
}

static inline void matvec_q8(const QT *t, const float *x, float *y) {
  static int8_t xq[LLM_Q8_MAX_INPUT];
  float xs;
  quantize_act(x, t->cols, xq, &xs);
  if (t->w8 != NULL) { matvec_i8_range(t, xq, xs, y, 0, t->rows); return; }
  matvec_q8_range(t, xq, xs, y, 0, t->rows);
}

// llm_forward dispatches through MATVEC so one flag flips the whole model.
#ifdef LLM_INT8_ACT
#define MATVEC matvec_q8
#else
#define MATVEC matvec_q
#endif
static inline void rmsnorm(const float *x, const float *w, int n, float *out) {
  float ss = 0.f;
  for (int i = 0; i < n; i++) ss += x[i] * x[i];
  float inv = 1.f / sqrtf(ss / n + RMS_EPS);
  if (((uintptr_t)w & (sizeof(float) - 1)) == 0) {
    for (int i = 0; i < n; i++) out[i] = w[i] * x[i] * inv;
    return;
  }
  const uint8_t *wb = (const uint8_t *)w;
  for (int i = 0; i < n; i++) {
    float wi;
    memcpy(&wi, wb + (size_t)i * sizeof(float), sizeof wi);
    out[i] = wi * x[i] * inv;
  }
}
static inline float gelu(float x) { return 0.5f * x * (1.f + erff(x * 0.70710678f)); }
static inline float silu(float x) { return x / (1.f + expf(-x)); }

// Parse header + bind every tensor only after validating its full extent.
// Returns 0 on success, negative on malformed/incompatible model data.
static int llm_load(const uint8_t *base, size_t image_len, Model *m) {
  if (!base || !m || image_len < LLM_HEADER_BYTES || sizeof(float) != 4) return -2;
  const uint8_t *end = base + image_len;
  uint32_t magic = llm_rd_u32(base + 0);
  uint32_t version = llm_rd_u32(base + 4);
  uint32_t header_bytes = llm_rd_u32(base + 8);
  uint32_t flags = llm_rd_u32(base + 12);
  if (magic != LLM_MAGIC) return -1;
  if (version == 0 || version > LLM_FORMAT_VERSION) return -3;
  if (header_bytes < LLM_HEADER_BYTES || header_bytes > LLM_HEADER_MAX ||
      header_bytes > image_len) return -2;
  if (flags & ~(uint32_t)LLM_FLAGS_KNOWN) return -3;

  const uint8_t *h = base + 16;
  uint32_t in_vocab = llm_rd_u32(h); h += 4;
  uint32_t out_vocab = llm_rd_u32(h); h += 4;
  int32_t hv[7];
  for (int i = 0; i < 7; ++i, h += 4) hv[i] = llm_rd_i32(h);
  uint32_t rope_bits = llm_rd_u32(h);
  memcpy(&m->c.rope_theta, &rope_bits, sizeof(rope_bits));

  if (in_vocab < 256 || in_vocab > 65536 || out_vocab < 1 || out_vocab > 65536)
    return -2;
  m->c.vocab = (int)in_vocab; m->out_vocab = (int)out_vocab;
  m->c.dim = hv[0]; m->c.n_layers = hv[1]; m->c.n_heads = hv[2];
  m->c.ffn = hv[3]; m->c.ple_dim = hv[4]; m->c.seq_len = hv[5]; m->c.group = hv[6];
  // Bound every dimension before it contributes to an allocation or pointer walk.
  if (m->c.dim < 1 || m->c.dim > 4096 ||
      m->c.ffn < 1 || m->c.ffn > 4096 ||
      m->c.ple_dim < 1 || m->c.ple_dim > 4096 ||
      m->c.seq_len < 2 || m->c.seq_len > 2048 ||
      m->c.group < 1 || m->c.group > 4096 ||
      m->c.n_layers < 1 || m->c.n_layers > LLM_MAX_LAYERS ||
      m->c.n_heads < 1 || m->c.n_heads > 128 ||
      m->c.dim % m->c.n_heads != 0 ||
      (m->c.dim / m->c.n_heads) % 2 != 0 ||
      !isfinite(m->c.rope_theta) || m->c.rope_theta <= 0.0f) return -2;
  if ((flags & LLM_FLAG_TIED_HEAD) && m->out_vocab > m->c.vocab) return -2;
#ifdef LLM_INT8_ACT
  if (m->c.dim > LLM_Q8_MAX_INPUT || m->c.ffn > LLM_Q8_MAX_INPUT ||
      m->c.ple_dim > LLM_Q8_MAX_INPUT) return -2;
#endif

  m->head_matvec = NULL; m->layer_matvec = NULL;
  int D = m->c.dim, L = m->c.n_layers, P = m->c.ple_dim, F = m->c.ffn, V = m->c.vocab;
  const uint8_t *p = base + header_bytes;
#define LLM_BIND_Q(dst, rows, cols) do { p = bind_q(p, end, &(dst), (rows), (cols)); if (!p) return -4; } while (0)
#define LLM_BIND_F(dst, n) do { p = bind_f(p, end, &(dst), (n)); if (!p) return -4; } while (0)
  LLM_BIND_Q(m->tok_emb, V, D);
  LLM_BIND_Q(m->ple_model_proj, L * P, D);
  LLM_BIND_F(m->ple_proj_norm, P);
  LLM_BIND_Q(m->ple_table, V, L * P);
  for (int i = 0; i < L; i++) {
    LLM_BIND_F(m->attn_norm[i], D);
    LLM_BIND_Q(m->qkv[i], 3 * D, D);
    LLM_BIND_Q(m->attn_proj[i], D, D);
    LLM_BIND_F(m->ffn_norm[i], D);
    LLM_BIND_Q(m->gate[i], F, D);
    LLM_BIND_Q(m->up[i], F, D);
    LLM_BIND_Q(m->down[i], D, F);
    LLM_BIND_Q(m->ple_gate[i], P, D);
    LLM_BIND_Q(m->ple_proj[i], D, P);
    LLM_BIND_F(m->ple_norm[i], D);
  }
  LLM_BIND_F(m->out_norm, D);
  if (flags & LLM_FLAG_TIED_HEAD) {
    m->out_head = m->tok_emb;
    m->out_head.rows = m->out_vocab;
  } else {
    LLM_BIND_Q(m->out_head, m->out_vocab, D);
  }
#undef LLM_BIND_Q
#undef LLM_BIND_F
  m->image_bytes = (size_t)(p - base);
  return 0;
}

/* ---- int8 staging -------------------------------------------------------
 * Costs 2x the bytes of the int4 form. The caller supplies the buffer, so
 * placement is the platform's choice. */
/* Byte offset of the float scale array in a staged buffer. rows*cols need not
 * be a multiple of 4, so the offset is rounded up to keep the float* aligned. */
static inline size_t llm_stage_scale_offset(const QT *t) {
  size_t w_bytes = (size_t)t->rows * t->cols * sizeof(int8_t);
  return (w_bytes + sizeof(float) - 1) & ~(size_t)(sizeof(float) - 1);
}

static inline size_t llm_stage_int8_bytes(const QT *t) {
  return llm_stage_scale_offset(t)
       + (size_t)t->rows * t->n_groups * sizeof(float);
}

static inline void llm_stage_int8(QT *t, void *buffer) {
  int8_t *w = (int8_t *)buffer;
  float *sc = (float *)((uint8_t *)buffer + llm_stage_scale_offset(t));
  for (int r = 0; r < t->rows; r++) {
#if defined(ARDUINO_ARCH_ESP32)
    // Int8 staging can visit millions of parameters on first boot. Feed the
    // loop-task watchdog periodically so optional model setup cannot reboot
    // the miner before it reaches the network loop.
    if ((r & 31) == 0) esp_task_wdt_reset();
#endif
    const uint8_t *row = t->codes + (size_t)r * t->row_bytes;
    int8_t *dst = w + (size_t)r * t->cols;
    for (int j = 0; j < t->cols; j++) {
      uint8_t byte = row[j >> 1];
      int code = (j & 1) ? (byte >> 4) : (byte & 0xF);
      dst[j] = (int8_t)(code - 8);
    }
    for (int gi = 0; gi < t->n_groups; gi++)
      sc[(size_t)r * t->n_groups + gi] =
          qt_scale_value(t, (size_t)r * (size_t)t->n_groups + (size_t)gi);
  }
  t->w8 = w;
  t->scale8 = sc;
}

/* Stage every per-position tensor, one allocation per tensor: a multi-megabyte
 * contiguous request fails on a fragmented heap even when total free is larger.
 * Returns the number staged; a tensor whose allocation fails keeps the int4
 * path. Callers requiring a guaranteed placement compare this against
 * llm_core_stage_count(). */
static inline int llm_stage_core_int8_alloc(Model *m, void *(*alloc)(size_t)) {
  int staged = 0;
  QT *tensors[7];
  void *buf = alloc(llm_stage_int8_bytes(&m->ple_model_proj));
  if (buf) { llm_stage_int8(&m->ple_model_proj, buf); ++staged; }
  for (int l = 0; l < m->c.n_layers; l++) {
    tensors[0] = &m->qkv[l];       tensors[1] = &m->attn_proj[l];
    tensors[2] = &m->gate[l];      tensors[3] = &m->up[l];
    tensors[4] = &m->down[l];      tensors[5] = &m->ple_gate[l];
    tensors[6] = &m->ple_proj[l];
    for (int i = 0; i < 7; i++) {
      void *b = alloc(llm_stage_int8_bytes(tensors[i]));
      if (b) { llm_stage_int8(tensors[i], b); ++staged; }
    }
  }
  return staged;
}

/* Number of tensors llm_stage_core_int8_alloc attempts. */
static inline int llm_core_stage_count(const Model *m) {
  return 1 + 7 * m->c.n_layers;
}

// Scratch buffers, caller-allocated (host: malloc; device: PSRAM).
typedef struct Scratch {
  float *x, *h, *qkv, *att, *g1, *g2, *ple, *tmpP, *trow, *logits;
  float *scores; // [seq_len], reused by each attention head
  float *kcache, *vcache; // [L * seq_len * D]
#ifdef LLM_PROFILE
  struct {
    uint64_t input_us, attn_us, ffn_us, ple_us, head_us;
    uint32_t calls;
  } profile;
#endif
} Scratch;

#ifdef LLM_PROFILE
static void llm_profile_reset(Scratch *s) {
  memset(&s->profile, 0, sizeof(s->profile));
}
#endif

// One decode step: token at position pos -> logits[V]. KV cache persists across calls.
/* Per-layer matvec dispatch: platform hook if set, otherwise MATVEC. */
#define LLM_LMV(m, t, x, y) \
  do { if ((m)->layer_matvec) (m)->layer_matvec((t), (x), (y)); \
       else MATVEC((t), (x), (y)); } while (0)

static void llm_forward(Model *m, int token, int pos, Scratch *s) {
  int D = m->c.dim, L = m->c.n_layers, P = m->c.ple_dim, F = m->c.ffn;
  int H = m->c.n_heads, Dh = D / H, S = m->c.seq_len;
#ifdef LLM_PROFILE
  uint64_t profile_t0 = (uint64_t)LLM_PROFILE_NOW();
#endif

  deq_row(&m->tok_emb, token, s->x);           // embedding

  // ---- per-layer input: (RMSNorm(proj(x)/sqrt(D)) + table[tok]*sqrt(P)) / sqrt(2)
  LLM_LMV(m, &m->ple_model_proj, s->x, s->tmpP); // [L*P]
  float dscale = 1.f / sqrtf((float)D);
  for (int i = 0; i < L * P; i++) s->tmpP[i] *= dscale;
  for (int l = 0; l < L; l++)
    rmsnorm(s->tmpP + l * P, m->ple_proj_norm, P, s->tmpP + l * P);
  deq_row(&m->ple_table, token, s->trow);      // [L*P]
  float sp = sqrtf((float)P), inv2 = 0.70710678f;
  for (int i = 0; i < L * P; i++)
    s->ple[i] = (s->tmpP[i] + s->trow[i] * sp) * inv2;

  // RoPE frequencies are identical across every head and layer at a position.
  // Reuse trow (dead after constructing s->ple) instead of recomputing the same
  // pow/cos/sin values L*H times.
  float *rope_c = s->trow, *rope_s = s->trow + Dh / 2;
  for (int i = 0; i < Dh / 2; i++) {
    float freq = powf(m->c.rope_theta, -2.f * i / Dh);
    rope_c[i] = cosf(pos * freq);
    rope_s[i] = sinf(pos * freq);
  }
#ifdef LLM_PROFILE
  uint64_t profile_t1 = (uint64_t)LLM_PROFILE_NOW();
  s->profile.input_us += profile_t1 - profile_t0;
#endif

  for (int l = 0; l < L; l++) {
    // ---- attention
    rmsnorm(s->x, m->attn_norm[l], D, s->h);
    LLM_LMV(m, &m->qkv[l], s->h, s->qkv);        // [3D]
    float *q = s->qkv, *k = s->qkv + D, *v = s->qkv + 2 * D;
    // split-half RoPE at position pos, per head
    for (int hh = 0; hh < H; hh++) {
      float *qh = q + hh * Dh, *kh = k + hh * Dh;
      for (int i = 0; i < Dh / 2; i++) {
        float c = rope_c[i], sn = rope_s[i];
        float q1 = qh[i], q2 = qh[i + Dh / 2];
        qh[i] = q1 * c - q2 * sn; qh[i + Dh / 2] = q2 * c + q1 * sn;
        float k1 = kh[i], k2 = kh[i + Dh / 2];
        kh[i] = k1 * c - k2 * sn; kh[i + Dh / 2] = k2 * c + k1 * sn;
      }
    }
    float *kc = s->kcache + (size_t)l * S * D, *vc = s->vcache + (size_t)l * S * D;
    memcpy(kc + (size_t)pos * D, k, D * sizeof(float));
    memcpy(vc + (size_t)pos * D, v, D * sizeof(float));
    // causal attention over 0..pos
    float scale = 1.f / sqrtf((float)Dh);
    for (int hh = 0; hh < H; hh++) {
      float *qh = q + hh * Dh;
      float *ao = s->att + hh * Dh;
      for (int i = 0; i < Dh; i++) ao[i] = 0.f;
      float maxs = -1e30f;
      // pass 1: max for stable softmax
      for (int t = 0; t <= pos; t++) {
        float *kt = kc + (size_t)t * D + hh * Dh, dot = 0.f;
        for (int i = 0; i < Dh; i++) dot += qh[i] * kt[i];
        dot *= scale;
        s->scores[t] = dot;
        if (dot > maxs) maxs = dot;
      }
      float denom = 0.f;
      for (int t = 0; t <= pos; t++) {
        float w = expf(s->scores[t] - maxs); denom += w;
        float *vt = vc + (size_t)t * D + hh * Dh;
        for (int i = 0; i < Dh; i++) ao[i] += w * vt[i];
      }
      for (int i = 0; i < Dh; i++) ao[i] /= denom;
    }
    LLM_LMV(m, &m->attn_proj[l], s->att, s->h);
    for (int i = 0; i < D; i++) s->x[i] += s->h[i];
#ifdef LLM_PROFILE
    uint64_t profile_t2 = (uint64_t)LLM_PROFILE_NOW();
    s->profile.attn_us += profile_t2 - profile_t1;
#endif

    // ---- SwiGLU FFN
    rmsnorm(s->x, m->ffn_norm[l], D, s->h);
    LLM_LMV(m, &m->gate[l], s->h, s->g1);
    LLM_LMV(m, &m->up[l], s->h, s->g2);
    for (int i = 0; i < F; i++) s->g1[i] = silu(s->g1[i]) * s->g2[i];
    LLM_LMV(m, &m->down[l], s->g1, s->h);
    for (int i = 0; i < D; i++) s->x[i] += s->h[i];
#ifdef LLM_PROFILE
    uint64_t profile_t3 = (uint64_t)LLM_PROFILE_NOW();
    s->profile.ffn_us += profile_t3 - profile_t2;
#endif

    // ---- PLE gate: x += RMSNorm(ple_proj(gelu(ple_gate(x)) * ple_l))
    LLM_LMV(m, &m->ple_gate[l], s->x, s->g2);    // [P]
    for (int i = 0; i < P; i++) s->g2[i] = gelu(s->g2[i]) * s->ple[l * P + i];
    LLM_LMV(m, &m->ple_proj[l], s->g2, s->h);    // [D]
    rmsnorm(s->h, m->ple_norm[l], D, s->h);
    for (int i = 0; i < D; i++) s->x[i] += s->h[i];
#ifdef LLM_PROFILE
    profile_t1 = (uint64_t)LLM_PROFILE_NOW();
    s->profile.ple_us += profile_t1 - profile_t3;
#endif
  }

  rmsnorm(s->x, m->out_norm, D, s->x);
  // output head: logits[v] = dot(out_head_row[v], x). out_head is tok_emb when
  // the model ties them, and a separate tensor when it does not.
  if (m->head_matvec) m->head_matvec(&m->out_head, s->x, s->logits);
  else MATVEC(&m->out_head, s->x, s->logits);
#ifdef LLM_PROFILE
  s->profile.head_us += (uint64_t)LLM_PROFILE_NOW() - profile_t1;
  s->profile.calls++;
#endif
}

#endif  // LLM_H

// --- Embedded project-local header: bpe_tokenizer.h ---
#ifndef BPE_TOKENIZER_H
#define BPE_TOKENIZER_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define BTK_FORMAT_VERSION 2
#define BTK_HEADER_BYTES 52
#define BTK_BYTE_TABLE_BYTES 512
#define BTK_MERGE_ENTRY_BYTES 6
#define BTK_MAX_INPUT_BYTES 512

/* Token ids and merge ranks are uint16 in the asset, so neither count can
 * exceed this. A corrupt header would otherwise send the binary search walking
 * past the end of the image. */
#define BTK_MAX_TABLE_ENTRIES 0x10000

/* bpe_encode_ascii failures. Negative so a caller can test for < 0 in bulk. */
#define BTK_ERR_TOO_LONG (-2)
#define BTK_ERR_NOT_ASCII (-3)
#define BTK_ERR_CAPACITY (-4)

typedef struct BpeTokenizer {
  const uint8_t *asset;
  uint32_t active_vocab;
  uint32_t merge_count;
  uint32_t merge_base;
  const uint8_t *byte_ids;
  const uint8_t *merges;
} BpeTokenizer;

static uint16_t btk_u16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t btk_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Returns 0 on success, -1 on an asset this encoder cannot read.
//
// asset_size is required, not advisory: the merge count is a field of the asset
// itself, so without a length there is nothing to check it against and a
// truncated table sends btk_merge_rank reading past the end of the image.
// The generated header supplies TOKENIZER_ENCODER_ASSET_SIZE for this argument.
//
// Nothing is written to tok until every check has passed, so a rejected asset
// cannot leave a half-populated tokenizer behind.
static int bpe_tokenizer_load(
    const uint8_t *asset, size_t asset_size, BpeTokenizer *tok) {
  if (asset == NULL || tok == NULL) return -1;
  /* Enough bytes to read the header and byte table before trusting any field. */
  if (asset_size < BTK_HEADER_BYTES + BTK_BYTE_TABLE_BYTES) return -1;
  if (memcmp(asset, "BTK1", 4) != 0) return -1;
  if (btk_u32(asset + 4) != BTK_FORMAT_VERSION) return -1;

  uint32_t active_vocab = btk_u32(asset + 8);
  uint32_t merge_count = btk_u32(asset + 12);
  /* asset + 16 is reserved and deliberately not read. */
  uint32_t merge_base = btk_u32(asset + 20);

  /* The 256 single-byte symbols are always present, so the vocabulary cannot be
   * smaller than that. The upper bound is what a uint16 token id can address. */
  if (active_vocab < 256 || active_vocab > BTK_MAX_TABLE_ENTRIES) return -1;
  if (merge_count == 0 || merge_count > BTK_MAX_TABLE_ENTRIES) return -1;
  /* Rank 0 must name a real token, and rank merge_count-1 must too. Both bounds
   * matter: btk_encode_piece emits merge_base + rank as a uint16, so an id at or
   * past active_vocab is either outside the vocabulary or a wrapped value.
   * active_vocab is already capped above, so this also keeps the largest emitted
   * id, merge_base + merge_count - 1, inside uint16. */
  if (merge_base == 0 || merge_base >= active_vocab) return -1;
  if (merge_base + merge_count > active_vocab) return -1;

  /* Only now is merge_count trustworthy enough to size the table with. */
  size_t required = (size_t)BTK_HEADER_BYTES + BTK_BYTE_TABLE_BYTES +
                    (size_t)merge_count * BTK_MERGE_ENTRY_BYTES;
  if (asset_size < required) return -1;

  const uint8_t *byte_ids = asset + BTK_HEADER_BYTES;
  const uint8_t *merges = byte_ids + BTK_BYTE_TABLE_BYTES;
  for (uint32_t i = 0; i < 256; ++i)
    if (btk_u16(byte_ids + (size_t)i * 2) >= active_vocab) return -1;
  uint32_t previous_key = 0;
  for (uint32_t i = 0; i < merge_count; ++i) {
    const uint8_t *e = merges + (size_t)i * BTK_MERGE_ENTRY_BYTES;
    uint32_t key = btk_u32(e);
    uint32_t left = key >> 16, right = key & 0xFFFFu;
    uint32_t rank = btk_u16(e + 4);
    if (left >= active_vocab || right >= active_vocab || rank >= merge_count ||
        merge_base + rank >= active_vocab || (i > 0 && key <= previous_key)) return -1;
    previous_key = key;
  }
  tok->asset = asset;
  tok->active_vocab = active_vocab;
  tok->merge_count = merge_count;
  tok->merge_base = merge_base;
  tok->byte_ids = byte_ids;
  tok->merges = merges;
  return 0;
}

static uint16_t btk_byte_id(const BpeTokenizer *tok, uint8_t byte) {
  return btk_u16(tok->byte_ids + (size_t)byte * 2);
}

// Rank of the pair, or -1 if it is not a merge. Binary search: the table is
// sorted by key, and at 7000-odd entries a linear scan per adjacent pair per
// round would dominate encoding.
static int btk_merge_rank(
    const BpeTokenizer *tok, uint16_t left, uint16_t right) {
  uint32_t key = ((uint32_t)left << 16) | right;
  uint32_t lo = 0, hi = tok->merge_count;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    const uint8_t *entry = tok->merges + (size_t)mid * BTK_MERGE_ENTRY_BYTES;
    uint32_t candidate = btk_u32(entry);
    if (candidate < key) lo = mid + 1;
    else hi = mid;
  }
  if (lo == tok->merge_count) return -1;
  const uint8_t *entry = tok->merges + (size_t)lo * BTK_MERGE_ENTRY_BYTES;
  return btk_u32(entry) == key ? (int)btk_u16(entry + 4) : -1;
}

// Ranked BPE over one pre-token: repeatedly apply the lowest-ranked adjacent
// merge until none applies.
static int btk_encode_piece(
    const BpeTokenizer *tok,
    const uint8_t *piece,
    int piece_len,
    uint16_t *out,
    int out_cap) {
  if (!tok || !tok->byte_ids || !tok->merges || !piece || !out ||
      piece_len < 0 || out_cap < 0) return BTK_ERR_CAPACITY;
  if (piece_len > BTK_MAX_INPUT_BYTES || piece_len > out_cap)
    return BTK_ERR_TOO_LONG;
  int n = piece_len;
  for (int i = 0; i < n; i++) out[i] = btk_byte_id(tok, piece[i]);

  for (;;) {
    int best_rank = -1;
    uint16_t best_left = 0, best_right = 0;
    for (int i = 0; i + 1 < n; i++) {
      int rank = btk_merge_rank(tok, out[i], out[i + 1]);
      if (rank >= 0 && (best_rank < 0 || rank < best_rank)) {
        best_rank = rank;
        best_left = out[i];
        best_right = out[i + 1];
      }
    }
    if (best_rank < 0) break;

    int write = 0;
    for (int read = 0; read < n;) {
      if (read + 1 < n && out[read] == best_left &&
          out[read + 1] == best_right) {
        out[write++] = (uint16_t)(tok->merge_base + best_rank);
        read += 2;
      } else {
        out[write++] = out[read++];
      }
    }
    n = write;
  }
  return n;
}

static int btk_ascii_letter(uint8_t c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int btk_ascii_digit(uint8_t c) {
  return c >= '0' && c <= '9';
}

static int btk_ascii_space(uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' ||
         c == '\r' || c == '\f' || c == '\v';
}

static int btk_contraction_len(const uint8_t *s, int n) {
  static const char *suffixes[] = {"'s", "'t", "'re", "'ve", "'m", "'ll", "'d"};
  if (n < 2 || s[0] != '\'') return 0;
  for (unsigned i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    int len = (int)strlen(suffixes[i]);
    if (len <= n && memcmp(s, suffixes[i], (size_t)len) == 0) return len;
  }
  return 0;
}

// Mirrors the Hugging Face ByteLevel pre-tokenizer over the supported ASCII
// domain, then applies ranked BPE independently to each pre-token. Returns the
// number of ids written, or one of the BTK_ERR_* codes.
static int bpe_encode_ascii(
    const BpeTokenizer *tok,
    const char *text,
    uint16_t *out,
    int out_cap) {
  if (!tok || !tok->byte_ids || !tok->merges || !text || !out || out_cap < 0)
    return BTK_ERR_CAPACITY;
  int len = (int)strlen(text);
  if (len > BTK_MAX_INPUT_BYTES) return BTK_ERR_TOO_LONG;
  for (int i = 0; i < len; i++)
    if ((uint8_t)text[i] >= 0x80) return BTK_ERR_NOT_ASCII;

  uint16_t piece_ids[BTK_MAX_INPUT_BYTES];
  int pos = 0, written = 0;
  while (pos < len) {
    const uint8_t *s = (const uint8_t *)text;
    int start = pos, contraction = btk_contraction_len(s + pos, len - pos);
    if (contraction) {
      pos += contraction;
    } else if (
        s[pos] == ' ' && pos + 1 < len && btk_ascii_letter(s[pos + 1])) {
      pos += 2;
      while (pos < len && btk_ascii_letter(s[pos])) pos++;
    } else if (btk_ascii_letter(s[pos])) {
      while (pos < len && btk_ascii_letter(s[pos])) pos++;
    } else if (
        s[pos] == ' ' && pos + 1 < len && btk_ascii_digit(s[pos + 1])) {
      pos += 2;
      while (pos < len && btk_ascii_digit(s[pos])) pos++;
    } else if (btk_ascii_digit(s[pos])) {
      while (pos < len && btk_ascii_digit(s[pos])) pos++;
    } else if (
        s[pos] == ' ' && pos + 1 < len && !btk_ascii_space(s[pos + 1]) &&
        !btk_ascii_letter(s[pos + 1]) && !btk_ascii_digit(s[pos + 1])) {
      pos += 2;
      while (pos < len && !btk_ascii_space(s[pos]) &&
             !btk_ascii_letter(s[pos]) && !btk_ascii_digit(s[pos])) pos++;
    } else if (!btk_ascii_space(s[pos]) && !btk_ascii_letter(s[pos]) &&
               !btk_ascii_digit(s[pos])) {
      while (pos < len && !btk_ascii_space(s[pos]) &&
             !btk_ascii_letter(s[pos]) && !btk_ascii_digit(s[pos])) pos++;
    } else {
      while (pos < len && btk_ascii_space(s[pos])) pos++;
      // Before non-whitespace, the regex leaves the last whitespace byte to be
      // consumed as the optional prefix of the next token class.
      if (pos < len && pos - start > 1) pos--;
    }

    int n = btk_encode_piece(tok, s + start, pos - start, piece_ids,
                             BTK_MAX_INPUT_BYTES);
    if (n < 0 || written + n > out_cap) return BTK_ERR_CAPACITY;
    memcpy(out + written, piece_ids, (size_t)n * sizeof(uint16_t));
    written += n;
  }
  return written;
}
#endif  // BPE_TOKENIZER_H
#endif  // AI_USE_LLM
// ======= PROTOCOL CONSTANTS =======
static const char* const kDirName[6] = { "east", "west", "north", "south", "up", "down" };
static const int8_t kDirDx[6] = {  1, -1,  0,  0,  0,  0 };
static const int8_t kDirDy[6] = {  0,  0,  1, -1,  0,  0 };
static const int8_t kDirDz[6] = {  0,  0,  0,  0,  1, -1 };

#define AWAIT_NONE        0
#define AWAIT_MOVE        1
#define AWAIT_POW         2
#define AWAIT_MAZE_STATE  3

#define PH_WIFI           0
#define PH_NTP            1
#define PH_WS             2
#define PH_REGISTER       3
#define PH_CHALLENGE      4
#define PH_WAIT_MAZE      5
#define PH_MINE           6

#define WIFI_ATTEMPT      0
#define WIFI_BACKOFF      1
#define WIFI_UP           2

#define AI_NF             22   // learner feature count
// ======= HELPERS =======
#define DUE(ts)   ((int32_t)((uint32_t)millis() - (uint32_t)(ts)) >= 0)

static void logf_(const char* tag, const char* fmt, ...) {
  char buf[384];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  Serial.printf("[%8lu][MCX-%s] %s\r\n", (unsigned long)millis(), tag, buf);
}

// ── SHA256 one-shot (in-file implementation above) ─────────────────────────
static void mcxSha256(const uint8_t* in, size_t n, uint8_t out[32]) {
  McxSha256Ctx c;
  mcxSha256Init(&c);
  mcxSha256Update(&c, in, n);
  mcxSha256Final(&c, out);
  ((void)0);
}

static void hexEncode(const uint8_t* in, size_t n, char* out /* 2n+1 */) {
  static const char hd[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[i * 2]     = hd[in[i] >> 4];
    out[i * 2 + 1] = hd[in[i] & 0xF];
  }
  out[n * 2] = 0;
}

static int hexNib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool hexDecode(const char* hex, uint8_t* out, size_t outLen) {
  size_t n = strlen(hex);
  if (n != outLen * 2) return false;
  for (size_t i = 0; i < outLen; i++) {
    int hi = hexNib(hex[i * 2]), lo = hexNib(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

// ── keccak256 (Ethereum flavour, 0x01 padding) ──────────────────────────────
static const uint64_t kKeccakRC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
  0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
  0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
  0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
  0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
  0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
  0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
  0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const int kKeccakRot[24] = {
  1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
  27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};
static const int kKeccakPil[24] = {
  10, 7,  11, 17, 18, 3,  5,  16, 8,  21, 24, 4,
  15, 23, 19, 13, 12, 2,  20, 14, 22, 9,  6,  1
};

static inline uint64_t rol64(uint64_t x, int s) { return (x << s) | (x >> (64 - s)); }

static void keccakf(uint64_t st[25]) {
  for (int round = 0; round < 24; round++) {
    uint64_t bc[5];
    for (int i = 0; i < 5; i++)
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (int i = 0; i < 5; i++) {
      uint64_t t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    uint64_t t = st[1];
    for (int i = 0; i < 24; i++) {
      int j = kKeccakPil[i];
      uint64_t tmp = st[j];
      st[j] = rol64(t, kKeccakRot[i]);
      t = tmp;
    }
    for (int j = 0; j < 25; j += 5) {
      uint64_t row[5];
      for (int i = 0; i < 5; i++) row[i] = st[j + i];
      for (int i = 0; i < 5; i++)
        st[j + i] ^= (~row[(i + 1) % 5]) & row[(i + 2) % 5];
    }
    st[0] ^= kKeccakRC[round];
  }
}

static void keccak256(const uint8_t* in, size_t n, uint8_t out[32]) {
  uint64_t st[25];
  memset(st, 0, sizeof(st));
  const size_t rate = 136;
  uint8_t tmp[136];
  size_t off = 0;
  while (n - off >= rate) {
    for (size_t i = 0; i < rate; i++)
      ((uint8_t*)st)[i] ^= in[off + i];
    keccakf(st);
    off += rate;
  }
  size_t rem = n - off;
  memset(tmp, 0, rate);
  memcpy(tmp, in + off, rem);
  tmp[rem] ^= 0x01;
  tmp[rate - 1] ^= 0x80;
  for (size_t i = 0; i < rate; i++)
    ((uint8_t*)st)[i] ^= tmp[i];
  keccakf(st);
  for (size_t i = 0; i < 32; i++)
    out[i] = (uint8_t)((st[i >> 3] >> (8 * (i & 7))) & 0xFF);
}

// ── Self-drawing maze generation (local gen) ─────────────────────────────
// Exact port of node/PC _generate_maze_pure: same seed/size/density =>
// same maze bytes and same maze_root (keccak256 of flat z,y,x wall bytes).
// ConsensusRng: keccak256("MCXPOGRNGV1" || seed || counter_be64) stream,
// randbelow with 256-bit rejection sampling, identical stream consumption:
// BSP carve, Fisher-Yates shuffle of open cells, density walls, corridor
// pass. Wall acceptance is the exact articulation predicate the node
// evaluates (walling keeps open graph connected iff the candidate's open
// neighbours stay connected without it); it consumes no RNG.
// Memory: 1 byte/cell maze + 1 byte/cell visited + 2 bytes/cell queue +
// 2 bytes/cell open list. Dim 24: 13.5 + 13.5 + 27 + 27 = ~81 KiB peak
// scratch, freed after generation (maze buffer kept by caller).
struct McxConsensusRng {
  uint8_t seed[64];
  size_t seedLen;
  uint64_t counter;
};
static uint32_t mcxRandbelow(McxConsensusRng* r, uint32_t upper) {
  // limit = 2^256 - (2^256 % upper); reject value >= limit.
  uint32_t rem = 1 % upper;
  for (int i = 0; i < 256; i++) rem = (uint32_t)(((uint64_t)rem * 2) % upper);
  for (;;) {
    uint8_t in[11 + 64 + 8];
    memcpy(in, "MCXPOGRNGV1", 11);
    memcpy(in + 11, r->seed, r->seedLen);
    uint64_t c = r->counter++;
    for (int i = 0; i < 8; i++) in[11 + r->seedLen + i] = (uint8_t)(c >> (56 - 8 * i));
    uint8_t v[32];
    keccak256(in, 11 + r->seedLen + 8, v);
    if (rem != 0) {
      // limit bytes = 2^256 - rem (big-endian); reject v >= limit.
      uint8_t lim[32];
      memset(lim, 0xFF, 32);
      uint32_t borrow = rem - 1;
      for (int i = 31; i >= 0 && borrow; i--) {
        uint32_t sub = borrow & 0xFF;
        borrow >>= 8;
        if (lim[i] < sub) { lim[i] = (uint8_t)(lim[i] + 256 - sub); borrow += 1; }
        else lim[i] = (uint8_t)(lim[i] - sub);
      }
      if (memcmp(v, lim, 32) >= 0) continue;
    }
    uint32_t mod = 0;
    for (int i = 0; i < 32; i++) mod = (uint32_t)(((uint64_t)mod * 256 + v[i]) % upper);
    return mod;
  }
}
struct McxGenCtx {
  uint8_t* cells;   // 1 = wall, 0 = open, index (z*size+y)*size+x
  uint8_t* vis;
  uint16_t* que;
  int size;
  McxConsensusRng rng;
  uint32_t yieldCtr;
};
static inline int mcxGenIdx(const McxGenCtx* g, int x, int y, int z) {
  return (z * g->size + y) * g->size + x;
}
static void mcxGenYield(McxGenCtx* g) {
  if ((++g->yieldCtr & 0x3F) == 0) {
#if defined(ARDUINO_ARCH_ESP32)
    esp_task_wdt_reset();
    delay(1);  // feed IDLE/WDT; drawing flag already sent to node
#endif
  }
}
static void mcxGenCarve(McxGenCtx* g, int x0, int y0, int z0, int x1, int y1, int z1) {
  int width = x1 - x0, depth = y1 - y0, height = z1 - z0;
  int mn = width < depth ? width : depth;
  if (height < mn) mn = height;
  if (mn <= 2) {
    for (int z = z0; z < z1; z++)
      for (int y = y0; y < y1; y++)
        for (int x = x0; x < x1; x++) g->cells[mcxGenIdx(g, x, y, z)] = 0;
    return;
  }
  int axis = 0, maxDim = width;
  if (depth > maxDim) { axis = 1; maxDim = depth; }
  if (height > maxDim) { axis = 2; }
  int bounds[3][2] = {{x0, x1}, {y0, y1}, {z0, z1}};
  int low = bounds[axis][0], high = bounds[axis][1];
  int split = (int)mcxRandbelow(&g->rng, (uint32_t)(high - low - 2)) + low + 1;
  int a[3][2], b[3][2];
  memcpy(a, bounds, sizeof(a));
  memcpy(b, bounds, sizeof(b));
  a[axis][1] = split;
  b[axis][0] = split + 1;
  mcxGenCarve(g, a[0][0], a[1][0], a[2][0], a[0][1], a[1][1], a[2][1]);
  mcxGenCarve(g, b[0][0], b[1][0], b[2][0], b[0][1], b[1][1], b[2][1]);
  int passage[3];
  passage[0] = (int)mcxRandbelow(&g->rng, (uint32_t)(x1 - x0)) + x0;
  passage[1] = (int)mcxRandbelow(&g->rng, (uint32_t)(y1 - y0)) + y0;
  passage[2] = (int)mcxRandbelow(&g->rng, (uint32_t)(z1 - z0)) + z0;
  passage[axis] = split;
  g->cells[mcxGenIdx(g, passage[0], passage[1], passage[2])] = 0;
  passage[axis] += 1;
  g->cells[mcxGenIdx(g, passage[0], passage[1], passage[2])] = 0;
}
// BFS over open cells from startIdx (never entering blockedIdx, -1 = none).
// Returns visited count; vis[] left marked for visited cells.
static int mcxGenBfs(McxGenCtx* g, int startIdx, int blockedIdx) {
  int size = g->size, cells = size * size * size;
  memset(g->vis, 0, (size_t)cells);
  int head = 0, tail = 0;
  g->que[tail++] = (uint16_t)startIdx;
  g->vis[startIdx] = 1;
  static const int8_t D[6][3] = {{1,0,0},{-1,0,0},{0,1,0},{0,-1,0},{0,0,1},{0,0,-1}};
  while (head < tail) {
    int ci = g->que[head++];
    int cz = ci / (size * size), rem = ci % (size * size);
    int cy = rem / size, cx = rem % size;
    for (int d = 0; d < 6; d++) {
      int nx = cx + D[d][0], ny = cy + D[d][1], nz = cz + D[d][2];
      if (nx < 0 || ny < 0 || nz < 0 || nx >= size || ny >= size || nz >= size) continue;
      int ni = mcxGenIdx(g, nx, ny, nz);
      if (ni == blockedIdx || g->vis[ni] || g->cells[ni]) continue;
      g->vis[ni] = 1;
      g->que[tail++] = (uint16_t)ni;
    }
  }
  return tail;
}
static bool mcxGenConnected(McxGenCtx* g, int totalOpen) {
  return mcxGenBfs(g, 0, -1) == totalOpen;
}
// Exact articulation predicate: wall (x,y,z) iff its open neighbours stay
// connected without it. Caller guarantees maze connected before the wall.
static bool mcxGenTryWall(McxGenCtx* g, int x, int y, int z) {
  mcxGenYield(g);
  int size = g->size;
  static const int8_t D[6][3] = {{1,0,0},{-1,0,0},{0,1,0},{0,-1,0},{0,0,1},{0,0,-1}};
  int nbrs[6], nn = 0;
  for (int d = 0; d < 6; d++) {
    int nx = x + D[d][0], ny = y + D[d][1], nz = z + D[d][2];
    if (nx < 0 || ny < 0 || nz < 0 || nx >= size || ny >= size || nz >= size) continue;
    int ni = mcxGenIdx(g, nx, ny, nz);
    if (!g->cells[ni]) nbrs[nn++] = ni;
  }
  if (nn == 0) return false;  // cannot happen in a connected maze; fail safe
  if (nn > 1) {
    // Local 2-step fast path (node _local_wall_keeps_connected): neighbours
    // sharing an open diagonal cell are linked without the candidate; if
    // all link into one component the wall is provably safe. Exact same
    // decision as the BFS below, which runs only when this cannot prove it.
    int parent[6];
    for (int i = 0; i < nn; i++) parent[i] = i;
    // neighbour direction indices in D order, recovered from offsets
    int dirs[6], nd = 0;
    for (int d = 0; d < 6; d++) {
      int nx = x + D[d][0], ny = y + D[d][1], nz = z + D[d][2];
      if (nx < 0 || ny < 0 || nz < 0 || nx >= size || ny >= size || nz >= size) continue;
      if (!g->cells[mcxGenIdx(g, nx, ny, nz)]) dirs[nd++] = d;
    }
    for (int i = 0; i < nd; i++) {
      for (int j = i + 1; j < nd; j++) {
        int ux = D[dirs[i]][0], uy = D[dirs[i]][1], uz = D[dirs[i]][2];
        int vx = D[dirs[j]][0], vy = D[dirs[j]][1], vz = D[dirs[j]][2];
        if (ux == -vx && uy == -vy && uz == -vz) continue;
        int dx = x + ux + vx, dy = y + uy + vy, dz = z + uz + vz;
        if (dx < 0 || dy < 0 || dz < 0 || dx >= size || dy >= size || dz >= size) continue;
        if (g->cells[mcxGenIdx(g, dx, dy, dz)]) continue;
        int ri = i, rj = j;
        while (parent[ri] != ri) ri = parent[ri];
        while (parent[rj] != rj) rj = parent[rj];
        if (ri != rj) parent[ri] = rj;
      }
    }
    int r0 = 0;
    while (parent[r0] != r0) r0 = parent[r0];
    bool linked = true;
    for (int i = 0; i < nd; i++) {
      int ri = i;
      while (parent[ri] != ri) ri = parent[ri];
      if (ri != r0) { linked = false; break; }
    }
    if (!linked) {
    int ci = mcxGenIdx(g, x, y, z);
    mcxGenBfs(g, nbrs[0], ci);
    for (int i = 1; i < nn; i++)
      if (!g->vis[nbrs[i]]) return false;
    }
  }
  g->cells[mcxGenIdx(g, x, y, z)] = 1;
  return true;
}
// Generate into a fresh malloc'd buffer (caller owns). NULL on bad input/OOM.
static uint8_t* mcxGenerateMazeLocal(const char* seedHex, int size, int densityPpm) {
  if (!seedHex || size < 5 || size > MAX_MAZE_DIM) return NULL;
  size_t hexLen = strlen(seedHex);
  if (hexLen == 0 || hexLen % 2 != 0 || hexLen > 128) return NULL;
  McxGenCtx g;
  memset(&g, 0, sizeof(g));
  g.size = size;
  g.rng.seedLen = hexLen / 2;
  for (size_t i = 0; i < g.rng.seedLen; i++) {
    int hi = hexNib(seedHex[i * 2]), lo = hexNib(seedHex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return NULL;
    g.rng.seed[i] = (uint8_t)((hi << 4) | lo);
  }
  int cells = size * size * size;
  g.cells = (uint8_t*)malloc((size_t)cells);
  g.vis = (uint8_t*)malloc((size_t)cells);
  g.que = (uint16_t*)malloc((size_t)cells * sizeof(uint16_t));
  uint16_t* openList = (uint16_t*)malloc((size_t)cells * sizeof(uint16_t));
  if (!g.cells || !g.vis || !g.que || !openList) {
    free(g.cells); free(g.vis); free(g.que); free(openList);
    return NULL;
  }
  memset(g.cells, 1, (size_t)cells);
  mcxGenCarve(&g, 0, 0, 0, size, size, size);
  g.cells[0] = 0;
  g.cells[cells - 1] = 0;
  int totalOpen = 0;
  for (int i = 0; i < cells; i++) if (!g.cells[i]) totalOpen++;
  if (!mcxGenConnected(&g, totalOpen)) {
    memset(g.cells, 0, (size_t)cells);
    totalOpen = cells;
  }
  double densityRatio = densityPpm / 1000000.0;
  if (densityRatio < 0.25) densityRatio = 0.25;
  if (densityRatio > 0.90) densityRatio = 0.90;
  int nOpen = 0;
  for (int z = 0; z < size; z++)
    for (int y = 0; y < size; y++)
      for (int x = 0; x < size; x++) {
        if (g.cells[mcxGenIdx(&g, x, y, z)]) continue;
        if ((x == 0 && y == 0 && z == 0) ||
            (x == size - 1 && y == size - 1 && z == size - 1)) continue;
        openList[nOpen++] = (uint16_t)mcxGenIdx(&g, x, y, z);
      }
  for (int i = nOpen - 1; i > 0; i--) {
    int j = (int)mcxRandbelow(&g.rng, (uint32_t)(i + 1));
    uint16_t t = openList[i]; openList[i] = openList[j]; openList[j] = t;
    mcxGenYield(&g);
  }
  int extra = (int)(nOpen * densityRatio);
  for (int i = 0; i < extra; i++) {
    int ci = openList[i];
    int cz = ci / (size * size), rem = ci % (size * size);
    if (mcxGenTryWall(&g, rem % size, rem / size, cz)) totalOpen--;
  }
  for (int axis = 0; axis < 3; axis++) {
    for (int a = 0; a < size; a++) {
      for (int b = 0; b < size; b++) {
        int run = 0;
        for (int c = 0; c < size; c++) {
          int coords[3];
          coords[axis] = c;
          coords[(axis + 1) % 3] = a;
          coords[(axis + 2) % 3] = b;
          int x = coords[0], y = coords[1], z = coords[2];
          if (!g.cells[mcxGenIdx(&g, x, y, z)]) {
            run++;
            if (run >= 2 && mcxRandbelow(&g.rng, 100) < 95) {
              if (!((x == 0 && y == 0 && z == 0) ||
                    (x == size - 1 && y == size - 1 && z == size - 1))) {
                if (mcxGenTryWall(&g, x, y, z)) totalOpen--;
              }
              run = 0;
            }
          } else {
            run = 0;
          }
        }
      }
    }
  }
  if (!mcxGenConnected(&g, totalOpen)) memset(g.cells, 0, (size_t)cells);
  free(g.vis);
  free(g.que);
  free(openList);
  return g.cells;
}

// ── secp256k1 signing (micro-ecc) ───────────────────────────────────────────
static uint8_t gPriv[32];   // declared early: mcxSign below needs it

static int mcxUeccRng(uint8_t* dest, unsigned size) {
  for (unsigned i = 0; i < size; i++) dest[i] = (uint8_t)(esp_random() & 0xFF);
  return 1;
}

// secp256k1 n/2 (big-endian). s above this must be flipped to n-s (low-s).
static const uint8_t kSecpNHalf[32] = {
  0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D,
  0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0
};
// secp256k1 n (big-endian)
static const uint8_t kSecpN[32] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
  0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
  0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
};

static bool isHighS(const uint8_t s[32]) {
  return memcmp(s, kSecpNHalf, 32) > 0;
}

static void negateS(uint8_t s[32]) {
  // s = n - s, 256-bit big-endian borrow arithmetic.
  uint32_t borrow = 0;
  for (int i = 31; i >= 0; i--) {
    uint32_t sub = (uint32_t)kSecpN[i] - s[i] - borrow;
    s[i] = (uint8_t)(sub & 0xFF);
    borrow = (sub >> 8) & 1;
  }
}

// ECDSA(SHA256(msg)) -> 128 lowercase hex (r||s, low-s) — matches sign_bytes().
static bool mcxSign(const uint8_t* msg, size_t len, char outHex[129]) {
  uint8_t h[32], sig[64];
  mcxSha256(msg, len, h);
  if (!uECC_sign(gPriv, h, 32, sig, uECC_secp256k1())) return false;
  if (isHighS(sig + 32)) negateS(sig + 32);
  hexEncode(sig, 64, outHex);
  return true;
}
// ======= MINI JSON (block signing) =======
// Canonical JSON reproducing Python:
//   json.dumps(v, sort_keys=True, separators=(",",":"), ensure_ascii=False)
// Numbers keep their ORIGINAL text (the node emitted Python repr already, so
// byte-preservation is exact). Strings are decoded and re-escaped with
// json.dumps(ensure_ascii=False) rules. Excluded top-level fields (hash,
// signature, pqc_signature, finalized) are dropped only at emit root — the
// server's block_signing_payload() strips only the top-level dict.


// MiniJSON types are embedded unconditionally above so this parser remains
// available even when AI_USE_LLM is disabled.

// local patch: a JSON parse may use heap in 4 KB chunks, but must never eat the last
// MCX_ARENA_HEAP_RESERVE bytes: Wi-Fi/lwIP/mbedTLS allocate from the same heap.
static inline size_t mcxFreeHeap() { return (size_t)ESP.getFreeHeap(); }

static void arenaRelease(Arena* a);
static void* arenaAlloc(Arena* a, size_t bytes) {
  if (!a) return NULL;
  if (bytes > SIZE_MAX - 7u - MCX_ARENA_HDR) return NULL;
  bytes = (bytes + 7u) & ~(size_t)7u;
  if (a->grow) {
    // Chunked mode: a fragmented ESP32 heap has no 100+ KB block but plenty of 4 KB ones.
    if (!a->base || bytes > a->cap - a->used) {
      size_t need = MCX_ARENA_HDR + bytes;
      size_t sz = need > MCX_ARENA_CHUNK ? need : MCX_ARENA_CHUNK;
      if (a->total > a->budget || sz > a->budget - a->total) { a->full = true; return NULL; }
      if (mcxFreeHeap() < sz + a->reserve) { a->full = true; return NULL; }
      ArenaChunk* c = (ArenaChunk*)malloc(sz);
      if (!c) { a->full = true; return NULL; }
      c->next = a->chunks;
      a->chunks = c;
      a->total += sz;
      a->base = (uint8_t*)c + MCX_ARENA_HDR;
      a->cap = sz - MCX_ARENA_HDR;
      a->used = 0;
    }
  } else if (!a->base || a->used > a->cap) {
    return NULL;
  }
  if (bytes > a->cap - a->used) { a->full = true; return NULL; }
  void* p = a->base + a->used;
  a->used += bytes;
  return p;
}

// local patch: free every chunk of a chunked Arena (and forget the current block)
static void arenaRelease(Arena* a) {
  ArenaChunk* c = a->chunks;
  while (c) { ArenaChunk* n = c->next; free(c); c = n; }
  a->chunks = NULL; a->base = NULL; a->cap = 0; a->used = 0; a->total = 0;
}

// Validate raw UTF-8 before JSON parsing/canonical signing. Invalid UTF-8 can be
// replaced by terminal/logging layers with '?' and, more importantly, different
// decoders may hash different byte sequences. Valid non-ASCII UTF-8 is preserved.
static bool mcxValidUtf8(const uint8_t* s, size_t n) {
  if (!s && n) return false;
  size_t i = 0;
  while (i < n) {
    uint8_t c = s[i++];
    if (c <= 0x7Fu) continue;
    if (c >= 0xC2u && c <= 0xDFu) {
      if (i >= n || (s[i] & 0xC0u) != 0x80u) return false;
      ++i;
      continue;
    }
    if (c >= 0xE0u && c <= 0xEFu) {
      if (i + 1 >= n) return false;
      uint8_t b1 = s[i], b2 = s[i + 1];
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
      if ((c == 0xE0u && b1 < 0xA0u) || (c == 0xEDu && b1 >= 0xA0u)) return false;
      i += 2;
      continue;
    }
    if (c >= 0xF0u && c <= 0xF4u) {
      if (i + 2 >= n) return false;
      uint8_t b1 = s[i], b2 = s[i + 1], b3 = s[i + 2];
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u ||
          (b3 & 0xC0u) != 0x80u) return false;
      if ((c == 0xF0u && b1 < 0x90u) || (c == 0xF4u && b1 >= 0x90u)) return false;
      i += 3;
      continue;
    }
    return false;
  }
  return true;
}

static void mjSkipWs(MjParser* q) {
  while (q->p < q->end && (*q->p == ' ' || *q->p == '\t' || *q->p == '\n' || *q->p == '\r')) q->p++;
}

static bool mjUtf8Append(char* dst, uint32_t* len, uint32_t cap, uint32_t cp) {
  if (cp < 0x80) {
    if (*len + 1 > cap) return false;
    dst[(*len)++] = (char)cp;
  } else if (cp < 0x800) {
    if (*len + 2 > cap) return false;
    dst[(*len)++] = (char)(0xC0 | (cp >> 6));
    dst[(*len)++] = (char)(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    if (*len + 3 > cap) return false;
    dst[(*len)++] = (char)(0xE0 | (cp >> 12));
    dst[(*len)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
    dst[(*len)++] = (char)(0x80 | (cp & 0x3F));
  } else {
    if (*len + 4 > cap) return false;
    dst[(*len)++] = (char)(0xF0 | (cp >> 18));
    dst[(*len)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
    dst[(*len)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
    dst[(*len)++] = (char)(0x80 | (cp & 0x3F));
  }
  return true;
}

static bool mjHex4(const char* s, const char* end, uint32_t* cp) {
  if (end - s < 4) return false;
  uint32_t v = 0;
  for (int i = 0; i < 4; i++) {
    int h = hexNib(s[i]);
    if (h < 0) return false;
    v = (v << 4) | (uint32_t)h;
  }
  *cp = v;
  return true;
}

// Two-pass sizing: exact decoded length of the string starting at s
// (just after the opening quote). Decoded output is never longer than the
// raw span, but sizing exactly keeps the arena small for many-keyed objects.
static bool mjStringNeed(const char* s, const char* end, size_t* need) {
  size_t n = 0;
  while (s < end) {
    char c = *s;
    if (c == '"') { *need = n; return true; }
    if ((uint8_t)c < 0x20) return false;
    if (c != '\\') { n++; s++; continue; }
    s++;
    if (s >= end) return false;
    char e = *s++;
    if (e == 'u') {
      uint32_t cp;
      if (!mjHex4(s, end, &cp)) return false;
      s += 4;
      if (cp >= 0xD800 && cp <= 0xDBFF) {
        if (end - s >= 6 && s[0] == '\\' && s[1] == 'u') {
          uint32_t lo;
          if (!mjHex4(s + 2, end, &lo) || lo < 0xDC00 || lo > 0xDFFF) return false;
          s += 6;
          n += 4;
        } else return false;
      } else {
        if (cp >= 0xDC00 && cp <= 0xDFFF) return false; // orphan low surrogate
        n += (cp < 0x80) ? 1 : (cp < 0x800) ? 2 : 3;
      }
    } else {
      n += 1;   // \" \\ \/ \b \f \n \r \t or invalid (validated in pass 2)
    }
  }
  return false;
}

// Decode a JSON string (q->p just after the opening quote). Returns arena ptr.
static char* mjParseString(MjParser* q, uint32_t* outLen) {
  if (q->zc) {   // local patch (block signing): no escape in the string -> use it in place, not NUL-terminated
    const char* b = q->p;
    const char* e = b;
    while (e < q->end && *e != '"' && *e != '\\' && (uint8_t)*e >= 0x20) e++;
    if (e < q->end && *e == '"') { *outLen = (uint32_t)(e - b); q->p = e + 1; return (char*)b; }
  }
  size_t need = 0;
  if (!mjStringNeed(q->p, q->end, &need)) { q->fail = true; return NULL; }
  char* dst = (char*)arenaAlloc(q->a, need + 1);
  if (!dst) { q->fail = true; return NULL; }
  uint32_t len = 0;
  const uint32_t cap = (uint32_t)need;
  while (q->p < q->end) {
    char c = *q->p;
    if (c == '"') { q->p++; dst[len] = 0; *outLen = len; return dst; }
    if ((uint8_t)c < 0x20) { q->fail = true; return NULL; }
    if (c != '\\') {
      if (len + 1 > cap) { q->fail = true; return NULL; }
      dst[len++] = c;
      q->p++;
      continue;
    }
    q->p++;
    if (q->p >= q->end) { q->fail = true; return NULL; }
    char e = *q->p++;
    bool ok = true;
    switch (e) {
      case '"':  dst[len++] = '"';  break;
      case '\\': dst[len++] = '\\'; break;
      case '/':  dst[len++] = '/';  break;
      case 'b':  dst[len++] = '\b'; break;
      case 'f':  dst[len++] = '\f'; break;
      case 'n':  dst[len++] = '\n'; break;
      case 'r':  dst[len++] = '\r'; break;
      case 't':  dst[len++] = '\t'; break;
      case 'u': {
        uint32_t cp;
        if (!mjHex4(q->p, q->end, &cp)) { q->fail = true; return NULL; }
        q->p += 4;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          if (q->end - q->p >= 6 && q->p[0] == '\\' && q->p[1] == 'u') {
            q->p += 2;
            uint32_t lo;
            if (!mjHex4(q->p, q->end, &lo)) { q->fail = true; return NULL; }
            q->p += 4;
            if (lo >= 0xDC00 && lo <= 0xDFFF)
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            else { q->fail = true; return NULL; }
          } else { q->fail = true; return NULL; }
        }
        ok = mjUtf8Append(dst, &len, cap, cp);
        break;
      }
      default: ok = false; break;
    }
    if (!ok) { q->fail = true; return NULL; }
  }
  q->fail = true;
  return NULL;
}

#define MJ_MAX_JSON_DEPTH 64
static Mj* mjParseValue(MjParser* q);
static Mj* mjParseValueDepth(MjParser* q, unsigned depth);

static Mj* mjNew(MjParser* q, MjType t) {
  Mj* v = (Mj*)arenaAlloc(q->a, sizeof(Mj));
  if (!v) { q->fail = true; return NULL; }
  v->t = (uint8_t)t;
  return v;
}

// local patch (block signing): end of the object/array that starts at s ('{' or '['), string-aware, or
// NULL if it does not close inside [s,end). Only brackets are matched; the content is checked when parsed.
static const char* mjSpanEnd(const char* s, const char* end) {
  int depth = 0;
  bool inStr = false;
  for (const char* e = s; e < end; e++) {
    char c = *e;
    if (inStr) {
      if (c == '\\') { e++; continue; }
      if (c == '"') inStr = false;
      continue;
    }
    if (c == '"') inStr = true;
    else if (c == '{' || c == '[') depth++;
    else if (c == '}' || c == ']') { if (--depth == 0) return e + 1; }
  }
  return NULL;
}

static Mj* mjParseValueDepth(MjParser* q, unsigned depth) {
  if (depth > MJ_MAX_JSON_DEPTH) { q->fail = true; return NULL; }
  mjSkipWs(q);
  if (q->fail || q->p >= q->end) { q->fail = true; return NULL; }
  char c = *q->p;
  if (q->lazyMin && depth >= 2 && (c == '{' || c == '[')) {
    // Block signing: a 50+ KB block as a tree needs more RAM than the chip has. Medium containers
    // (one maze update, ~1 KB) are kept as text and parsed only while being emitted, one at a time.
    const char* e = mjSpanEnd(q->p, q->end);
    if (e && (uint32_t)(e - q->p) >= q->lazyMin && (uint32_t)(e - q->p) < q->lazyMax) {
      Mj* v = mjNew(q, MJ_RAW);
      if (!v) return NULL;
      v->num.s = q->p; v->num.len = (uint32_t)(e - q->p);
      q->p = e;
      return v;
    }
  }
  if (c == '{') {
    q->p++;
    Mj* v = mjNew(q, MJ_OBJ);
    if (!v) return NULL;
    v->obj.kv = NULL; v->obj.n = 0;
    uint32_t cap = 16, n = 0;
    MjKV* kv = (MjKV*)arenaAlloc(q->a, cap * sizeof(MjKV));
    if (!kv) { q->fail = true; return NULL; }
    mjSkipWs(q);
    if (q->p < q->end && *q->p == '}') { q->p++; v->obj.kv = kv; v->obj.n = 0; return v; }
    for (;;) {
      mjSkipWs(q);
      if (q->p >= q->end || *q->p != '"') { q->fail = true; return NULL; }
      q->p++;
      uint32_t klen = 0;
      char* k = mjParseString(q, &klen);
      if (!k) return NULL;
      for (uint32_t j = 0; j < n; ++j) {
        if (kv[j].kl == klen && memcmp(kv[j].k, k, klen) == 0) {
          q->fail = true; return NULL; // duplicate JSON keys are ambiguous for signatures
        }
      }
      mjSkipWs(q);
      if (q->p >= q->end || *q->p != ':') { q->fail = true; return NULL; }
      q->p++;
      Mj* val = mjParseValueDepth(q, depth + 1);
      if (!val) return NULL;
      if (n == cap) {
        uint32_t ncap = cap * 2;
        MjKV* nkv = (MjKV*)arenaAlloc(q->a, ncap * sizeof(MjKV));
        if (!nkv) { q->fail = true; return NULL; }
        memcpy(nkv, kv, n * sizeof(MjKV));
        kv = nkv; cap = ncap;
      }
      kv[n].k = k; kv[n].kl = klen; kv[n].v = val; n++;
      mjSkipWs(q);
      if (q->p < q->end && *q->p == ',') { q->p++; continue; }
      if (q->p < q->end && *q->p == '}') { q->p++; break; }
      q->fail = true; return NULL;
    }
    v->obj.kv = kv; v->obj.n = n;
    return v;
  }
  if (c == '[') {
    q->p++;
    Mj* v = mjNew(q, MJ_ARR);
    if (!v) return NULL;
    uint32_t cap = 4, n = 0;     // local patch: was 16 (64 bytes for every [x,y,z])
    Mj** it = (Mj**)arenaAlloc(q->a, cap * sizeof(Mj*));
    if (!it) { q->fail = true; return NULL; }
    mjSkipWs(q);
    if (q->p < q->end && *q->p == ']') { q->p++; v->arr.it = it; v->arr.n = 0; return v; }
    for (;;) {
      Mj* val = mjParseValueDepth(q, depth + 1);
      if (!val) return NULL;
      if (n == cap) {
        uint32_t ncap = cap * 2;
        Mj** nit = (Mj**)arenaAlloc(q->a, ncap * sizeof(Mj*));
        if (!nit) { q->fail = true; return NULL; }
        memcpy(nit, it, n * sizeof(Mj*));
        it = nit; cap = ncap;
      }
      it[n++] = val;
      mjSkipWs(q);
      if (q->p < q->end && *q->p == ',') { q->p++; continue; }
      if (q->p < q->end && *q->p == ']') { q->p++; break; }
      q->fail = true; return NULL;
    }
    v->arr.it = it; v->arr.n = n;
    return v;
  }
  if (c == '"') {
    q->p++;
    Mj* v = mjNew(q, MJ_STR);
    if (!v) return NULL;
    uint32_t sl = 0;
    char* s = mjParseString(q, &sl);
    if (!s) return NULL;
    v->str.s = s; v->str.len = sl;
    return v;
  }
  if (c == 't' || c == 'f') {
    bool isT = (c == 't');
    const char* lit = isT ? "true" : "false";
    size_t l = isT ? 4 : 5;
    if ((size_t)(q->end - q->p) < l || memcmp(q->p, lit, l) != 0) { q->fail = true; return NULL; }
    q->p += l;
    Mj* v = mjNew(q, MJ_BOOL);
    if (!v) return NULL;
    v->b = isT;
    return v;
  }
  if (c == 'n') {
    if ((size_t)(q->end - q->p) < 4 || memcmp(q->p, "null", 4) != 0) { q->fail = true; return NULL; }
    q->p += 4;
    return mjNew(q, MJ_NULL);
  }
  if (c == '-' || (c >= '0' && c <= '9')) {
    const char* start = q->p;
    if (*q->p == '-') { q->p++; if (q->p >= q->end) { q->fail = true; return NULL; } }
    if (*q->p == '0') {
      q->p++;
      if (q->p < q->end && *q->p >= '0' && *q->p <= '9') { q->fail = true; return NULL; }
    } else if (*q->p >= '1' && *q->p <= '9') {
      do { q->p++; } while (q->p < q->end && *q->p >= '0' && *q->p <= '9');
    } else { q->fail = true; return NULL; }
    if (q->p < q->end && *q->p == '.') {
      q->p++;
      if (q->p >= q->end || *q->p < '0' || *q->p > '9') { q->fail = true; return NULL; }
      while (q->p < q->end && *q->p >= '0' && *q->p <= '9') q->p++;
    }
    if (q->p < q->end && (*q->p == 'e' || *q->p == 'E')) {
      q->p++;
      if (q->p < q->end && (*q->p == '+' || *q->p == '-')) q->p++;
      if (q->p >= q->end || *q->p < '0' || *q->p > '9') { q->fail = true; return NULL; }
      while (q->p < q->end && *q->p >= '0' && *q->p <= '9') q->p++;
    }
    Mj* v = mjNew(q, MJ_NUM);
    if (!v) return NULL;
    v->num.s = start;
    v->num.len = (uint32_t)(q->p - start);
    return v;
  }
  q->fail = true;
  return NULL;
}

static Mj* mjParseValue(MjParser* q) { return mjParseValueDepth(q, 0); }

// Append key/value (used to inject producer_pub / hash / signature).
static bool mjObjAppend(Mj* obj, Arena* a, const char* key, const char* val) {
  if (!obj || obj->t != MJ_OBJ) return false;
  uint32_t n = obj->obj.n;
  size_t kl = strlen(key), vl = strlen(val);
  // never emit duplicate keys: replace an existing value in place
  for (uint32_t i = 0; i < n; i++) {
    MjKV* kv = &obj->obj.kv[i];
    if (kv->kl == kl && memcmp(kv->k, key, kl) == 0) {
      char* vc = (char*)arenaAlloc(a, vl + 1);
      Mj* sv = (Mj*)arenaAlloc(a, sizeof(Mj));
      if (!vc || !sv) return false;
      memcpy(vc, val, vl + 1);
      sv->t = MJ_STR;
      sv->str.s = vc;
      sv->str.len = (uint32_t)vl;
      kv->v = sv;
      return true;
    }
  }
  MjKV* nk = (MjKV*)arenaAlloc(a, ((size_t)n + 1) * sizeof(MjKV));
  if (!nk) return false;
  if (n) memcpy(nk, obj->obj.kv, n * sizeof(MjKV));
  char* kcopy = (char*)arenaAlloc(a, kl + 1);
  char* vcopy = (char*)arenaAlloc(a, vl + 1);
  Mj* sv = (Mj*)arenaAlloc(a, sizeof(Mj));
  if (!kcopy || !vcopy || !sv) return false;
  memcpy(kcopy, key, kl + 1);
  memcpy(vcopy, val, vl + 1);
  sv->t = MJ_STR;
  sv->str.s = vcopy;
  sv->str.len = (uint32_t)vl;
  nk[n].k = kcopy;
  nk[n].kl = (uint32_t)kl;
  nk[n].v = sv;
  obj->obj.kv = nk;
  obj->obj.n = n + 1;
  return true;
}

static bool mjIsExcluded(const MjKV* kv) {
  static const char* ex[4] = { "hash", "signature", "pqc_signature", "finalized" };
  for (int i = 0; i < 4; i++) {
    size_t l = strlen(ex[i]);
    if (kv->kl == l && memcmp(kv->k, ex[i], l) == 0) return true;
  }
  return false;
}

static void outRaw(OutBuf* o, const char* s, size_t n) {
  if (o->fail) return;
  if (o->sink) {            // local patch: streaming mode, hand each full buffer to the sink
    while (n) {
      size_t room = o->cap - o->len;
      if (room == 0) {
        if (o->len == 0) { o->fail = true; return; }
        o->sink(o->sinkCtx, o->p, o->len);
        o->len = 0;
        room = o->cap;
      }
      size_t k = n < room ? n : room;
      memcpy(o->p + o->len, s, k);
      o->len += k; s += k; n -= k;
    }
    return;
  }
  if (o->len + n > o->cap) { o->fail = true; return; }
  memcpy(o->p + o->len, s, n);
  o->len += n;
}
static void outCh(OutBuf* o, char c) { outRaw(o, &c, 1); }

// json.dumps(..., ensure_ascii=False) string escaping.
static void outJsonString(OutBuf* o, const char* s, uint32_t n) {
  outCh(o, '"');
  for (uint32_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"')       outRaw(o, "\\\"", 2);
    else if (c == '\\') outRaw(o, "\\\\", 2);
    else if (c == '\b') outRaw(o, "\\b", 2);
    else if (c == '\f') outRaw(o, "\\f", 2);
    else if (c == '\n') outRaw(o, "\\n", 2);
    else if (c == '\r') outRaw(o, "\\r", 2);
    else if (c == '\t') outRaw(o, "\\t", 2);
    else if (c < 0x20) {
      char b[8];
      snprintf(b, sizeof(b), "\\u%04x", c);
      outRaw(o, b, 6);
    } else {
      outCh(o, (char)c);
    }
  }
  outCh(o, '"');
}

static int mjKvCmp(const void* a, const void* b) {
  const MjKV* x = *(const MjKV* const*)a;
  const MjKV* y = *(const MjKV* const*)b;
  uint32_t mn = x->kl < y->kl ? x->kl : y->kl;
  int c = memcmp(x->k, y->k, mn);
  if (c != 0) return c;
  return (x->kl > y->kl) - (x->kl < y->kl);
}

static void mjEmit(Mj* v, OutBuf* o, bool sort, bool dropExcludedAtRoot, int depth) {
  if (!v || o->fail) return;
  switch ((MjType)v->t) {
    case MJ_NULL: outRaw(o, "null", 4); break;
    case MJ_BOOL: outRaw(o, v->b ? "true" : "false", v->b ? 4 : 5); break;
    case MJ_NUM:  outRaw(o, v->num.s, v->num.len); break;
    case MJ_STR:  outJsonString(o, v->str.s, v->str.len); break;
    case MJ_RAW: {   // parse the kept text now, emit it, free it: memory is one element, not the whole block
      Arena a; a.base = NULL; a.cap = 0; a.used = 0; a.grow = true; a.budget = (size_t)1 << 20; a.reserve = 8u * 1024u;
      MjParser tp; tp.p = v->num.s; tp.end = v->num.s + v->num.len; tp.a = &a; tp.fail = false; tp.zc = true;
      Mj* sub = mjParseValue(&tp);
      if (tp.fail || !sub || tp.p != tp.end) o->fail = true;
      else mjEmit(sub, o, sort, false, depth);
      arenaRelease(&a);
      break;
    }
    case MJ_ARR: {
      outCh(o, '[');
      for (uint32_t i = 0; i < v->arr.n; i++) {
        if (i) outCh(o, ',');
        mjEmit(v->arr.it[i], o, sort, false, depth + 1);
      }
      outCh(o, ']');
      break;
    }
    case MJ_OBJ: {
      outCh(o, '{');
      uint32_t emitted = 0;
      if (sort && v->obj.n > 0) {
        const MjKV** order = (const MjKV**)malloc(v->obj.n * sizeof(MjKV*));
        if (!order) { o->fail = true; return; }
        uint32_t m = 0;
        for (uint32_t i = 0; i < v->obj.n; i++) {
          if (dropExcludedAtRoot && depth == 0 && mjIsExcluded(&v->obj.kv[i])) continue;
          order[m++] = &v->obj.kv[i];
        }
        qsort(order, m, sizeof(MjKV*), mjKvCmp);
        for (uint32_t i = 0; i < m; i++) {
          if (emitted++) outCh(o, ',');
          outJsonString(o, order[i]->k, order[i]->kl);
          outCh(o, ':');
          mjEmit((Mj*)order[i]->v, o, sort, false, depth + 1);
        }
        free(order);
      } else {
        for (uint32_t i = 0; i < v->obj.n; i++) {
          if (dropExcludedAtRoot && depth == 0 && mjIsExcluded(&v->obj.kv[i])) continue;
          if (emitted++) outCh(o, ',');
          outJsonString(o, v->obj.kv[i].k, v->obj.kv[i].kl);
          outCh(o, ':');
          mjEmit(v->obj.kv[i].v, o, sort, false, depth + 1);
        }
      }
      outCh(o, '}');
      break;
    }
  }
}
// local patch (block signing): incremental UTF-8 check with the same rules as mcxValidUtf8, so the
// signed block can be validated piece by piece while it is streamed instead of from one buffer.
struct Utf8Stream { uint32_t left = 0; uint8_t lo = 0x80, hi = 0xBF; bool bad = false; };
static void utf8StreamFeed(Utf8Stream* u, const char* s, size_t n) {
  for (size_t i = 0; i < n && !u->bad; i++) {
    uint8_t c = (uint8_t)s[i];
    if (u->left) {
      if (c < u->lo || c > u->hi) { u->bad = true; return; }
      u->lo = 0x80; u->hi = 0xBF; u->left--;
      continue;
    }
    if (c <= 0x7F) continue;
    if (c >= 0xC2 && c <= 0xDF) { u->left = 1; continue; }
    if (c >= 0xE0 && c <= 0xEF) { u->left = 2; if (c == 0xE0) u->lo = 0xA0; if (c == 0xED) u->hi = 0x9F; continue; }
    if (c >= 0xF0 && c <= 0xF4) { u->left = 3; if (c == 0xF0) u->lo = 0x90; if (c == 0xF4) u->hi = 0x8F; continue; }
    u->bad = true;
  }
}
static bool utf8StreamOk(const Utf8Stream* u) { return !u->bad && u->left == 0; }

// Emit  prefix + canonical(block) + '}'  through `sink` using the scratch buffer buf[cap]. Used twice
// per signed block (count pass, then send pass) so no contiguous copy of the block is ever needed.
static bool blkEmitSigned(Mj* block, const char* prefix, size_t pn, char* buf, size_t cap,
                          void (*sink)(void*, const char*, size_t), void* ctx) {
  OutBuf o; o.p = buf; o.cap = cap; o.len = 0; o.fail = false; o.sink = sink; o.sinkCtx = ctx;
  outRaw(&o, prefix, pn);
  mjEmit(block, &o, true, false, 0);
  if (!o.fail) outCh(&o, '}');
  if (o.fail) return false;
  if (o.len) sink(ctx, o.p, o.len);
  return true;
}
struct BlkCount { size_t n = 0; Utf8Stream u; };
static void blkCountSink(void* c, const char* p, size_t n) {
  mcxWdtFeed();
  BlkCount* b = (BlkCount*)c;
  b->n += n;
  utf8StreamFeed(&b->u, p, n);
}

// ── ArduinoJson shim (MiniJSON-backed) ─────────────────────────────────────
// Drop-in replacement for the small ArduinoJson API this sketch uses, built
// on the file's own MiniJSON parser (single-pass, arena-allocated, bounded:
// arena = payload_len * 24 + 32 KiB, freed when the document goes out of
// scope). No third-party library needed.
//   JsonDocument doc; deserializeJson(doc, payload, len);
//   doc["key"] | default   (int, int64_t, bool, const char*)
//   doc["key"].as<T>()     (T = int, int64_t, bool, const char*,
//                            JsonArrayConst, JsonObjectConst, JsonVariantConst)
//   .isNull() / .is<T>() / .size() / arr[i] / obj["key"]
// Numbers keep MiniJSON's lazy text form and are parsed on access; strings
// are the arena-decoded values (valid for the document's lifetime).

class DeserializationError {
 public:
  enum Code { Ok = 0, EmptyInput = 1, IncompleteInput = 2, InvalidInput = 3, NoMemory = 4, TooDeep = 5 };
  DeserializationError() : _code(Ok) {}
  explicit DeserializationError(int code) : _code(code) {}
  operator bool() const { return _code != Ok; }
  int code() const { return _code; }
  const char* c_str() const {
    switch (_code) {
      case EmptyInput: return "EmptyInput";
      case IncompleteInput: return "IncompleteInput";
      case InvalidInput: return "InvalidInput";
      case NoMemory: return "NoMemory";
      case TooDeep: return "TooDeep";
      default: return "Ok";
    }
  }
 private:
  int _code;
};

static const Mj* mjFindKey(const Mj* obj, const char* key) {
  if (!obj || obj->t != MJ_OBJ || !key) return NULL;
  size_t kl = strlen(key);
  for (uint32_t i = 0; i < obj->obj.n; i++) {
    const MjKV* kv = &obj->obj.kv[i];
    if (kv->kl == kl && memcmp(kv->k, key, kl) == 0) return kv->v;
  }
  return NULL;
}

static bool mjNumIsIntegral(const Mj* v) {
  if (!v || v->t != MJ_NUM) return false;
  const char* s = v->num.s;
  uint32_t n = v->num.len;
  if (n == 0) return false;
  uint32_t i = 0;
  if (s[0] == '-') {
    if (n == 1) return false;
    i = 1;
  }
  for (; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  return true;
}

static int64_t mjParseInt64(const Mj* v, int64_t fallback) {
  if (!v) return fallback;
  if (v->t == MJ_BOOL) return v->b ? 1 : 0;
  if (v->t != MJ_NUM) return fallback;
  const char* s = v->num.s;
  uint32_t n = v->num.len;
  if (n == 0) return fallback;
  bool neg = false;
  uint32_t i = 0;
  if (s[0] == '-') {
    neg = true;
    i = 1;
  }
  if (i >= n || s[i] < '0' || s[i] > '9') return fallback;
  uint64_t acc = 0;
  bool overflow = false;
  while (i < n && s[i] >= '0' && s[i] <= '9') {
    unsigned d = (unsigned)(s[i] - '0');
    if (acc > (UINT64_MAX - d) / 10) overflow = true;
    else acc = acc * 10 + d;
    i++;
  }
  if (overflow) return neg ? INT64_MIN : INT64_MAX;
  if (neg) {
    if (acc > (uint64_t)INT64_MAX + 1u) return INT64_MIN;
    if (acc == (uint64_t)INT64_MAX + 1u) return INT64_MIN;
    return -(int64_t)acc;
  }
  if (acc > (uint64_t)INT64_MAX) return INT64_MAX;
  return (int64_t)acc;
}

static double mjParseDouble(const Mj* v, double fallback) {
  if (!v) return fallback;
  if (v->t == MJ_BOOL) return v->b ? 1.0 : 0.0;
  if (v->t != MJ_NUM) return fallback;
  if (v->num.len >= 32) return fallback;
  char tmp[32];
  memcpy(tmp, v->num.s, v->num.len);
  tmp[v->num.len] = 0;
  char* end = NULL;
  double d = strtod(tmp, &end);
  if (end == tmp) return fallback;
  return d;
}

static bool mjIsInt64(const Mj* v) {
  if (!mjNumIsIntegral(v)) return false;
  const char* s = v->num.s;
  uint32_t n = v->num.len;
  bool neg = false;
  uint32_t i = 0;
  if (s[0] == '-') {
    neg = true;
    i = 1;
  }
  uint64_t acc = 0;
  while (i < n) {
    unsigned d = (unsigned)(s[i] - '0');
    if (acc > (UINT64_MAX - d) / 10) return false;
    acc = acc * 10 + d;
    i++;
  }
  if (neg) return acc <= (uint64_t)INT64_MAX + 1u;
  return acc <= (uint64_t)INT64_MAX;
}

static bool mjIsInt(const Mj* v) {
  if (!mjIsInt64(v)) return false;
  int64_t x = mjParseInt64(v, 0);
  return x >= INT32_MIN && x <= INT32_MAX;
}

class JsonVariantConst {
 public:
  JsonVariantConst() : _v(NULL) {}
  explicit JsonVariantConst(const Mj* v) : _v(v) {}
  bool isNull() const { return _v == NULL || _v->t == MJ_NULL; }
  const Mj* rawMj() const { return _v; }   // local patch (diagnostic)
  template <typename T> bool is() const { return _is((T*)nullptr); }
  template <typename T> T as() const { return _as((T*)nullptr); }
  JsonVariantConst operator[](const char* key) const {
    return JsonVariantConst(mjFindKey(_v, key));
  }
  JsonVariantConst operator[](size_t idx) const {
    if (!_v || _v->t != MJ_ARR || idx >= _v->arr.n) return JsonVariantConst();
    return JsonVariantConst(_v->arr.it[idx]);
  }
  JsonVariantConst operator[](int idx) const {
    return (idx < 0) ? JsonVariantConst() : operator[]((size_t)idx);
  }
  int operator|(int d) const {
    if (!_v || _v->t == MJ_NULL) return d;
    if (_v->t == MJ_NUM) return (int)mjParseInt64(_v, d);
    if (_v->t == MJ_BOOL) return _v->b ? 1 : 0;
    return d;
  }
  int64_t operator|(int64_t d) const {
    if (!_v || _v->t == MJ_NULL) return d;
    if (_v->t == MJ_NUM) return mjParseInt64(_v, d);
    if (_v->t == MJ_BOOL) return _v->b ? 1 : 0;
    return d;
  }
  bool operator|(bool d) const {
    if (!_v || _v->t == MJ_NULL) return d;
    if (_v->t == MJ_BOOL) return _v->b;
    if (_v->t == MJ_NUM) return mjParseInt64(_v, 0) != 0;
    return d;
  }
  const char* operator|(const char* d) const {
    if (!_v || _v->t != MJ_STR) return d;
    return _v->str.s;
  }
 private:
  const Mj* _v;
  bool _is(bool*) const { return _v && _v->t == MJ_BOOL; }
  bool _is(int*) const { return mjIsInt(_v); }
  bool _is(int64_t*) const { return mjIsInt64(_v); }
  bool _is(const char**) const { return _v && _v->t == MJ_STR; }
  bool _is(JsonArrayConst*) const { return _v && _v->t == MJ_ARR; }
  bool _is(JsonObjectConst*) const { return _v && _v->t == MJ_OBJ; }
  bool _is(JsonVariantConst*) const { return _v != NULL; }
  bool _as(bool*) const {
    if (!_v) return false;
    if (_v->t == MJ_BOOL) return _v->b;
    if (_v->t == MJ_NUM) return mjParseInt64(_v, 0) != 0;
    return false;
  }
  int _as(int*) const { return (int)mjParseInt64(_v, 0); }
  int64_t _as(int64_t*) const { return mjParseInt64(_v, 0); }
  double _as(double*) const { return mjParseDouble(_v, 0.0); }
  const char* _as(const char**) const {
    return (_v && _v->t == MJ_STR) ? _v->str.s : (const char*)NULL;
  }
  JsonArrayConst _as(JsonArrayConst*) const;    // defined below (needs JsonArrayConst)
  JsonObjectConst _as(JsonObjectConst*) const;  // defined below
  JsonVariantConst _as(JsonVariantConst*) const { return *this; }
};

class JsonArrayConst {
 public:
  JsonArrayConst() : _v(NULL) {}
  explicit JsonArrayConst(const Mj* v) : _v(v) {}
  bool isNull() const { return _v == NULL || _v->t != MJ_ARR; }
  size_t size() const { return (_v && _v->t == MJ_ARR) ? (size_t)_v->arr.n : 0; }
  JsonVariantConst operator[](size_t idx) const {
    if (!_v || _v->t != MJ_ARR || idx >= _v->arr.n) return JsonVariantConst();
    return JsonVariantConst(_v->arr.it[idx]);
  }
  JsonVariantConst operator[](int idx) const {
    return (idx < 0) ? JsonVariantConst() : operator[]((size_t)idx);
  }
 private:
  const Mj* _v;
};

class JsonObjectConst {
 public:
  JsonObjectConst() : _v(NULL) {}
  explicit JsonObjectConst(const Mj* v) : _v(v) {}
  bool isNull() const { return _v == NULL || _v->t != MJ_OBJ; }
  JsonVariantConst operator[](const char* key) const {
    return JsonVariantConst(mjFindKey(_v, key));
  }
 private:
  const Mj* _v;
};

// Wrapper conversions that need the complete wrapper types (defined here,
// after all three wrapper classes).
inline JsonArrayConst JsonVariantConst::_as(JsonArrayConst*) const {
  return JsonArrayConst(_v && _v->t == MJ_ARR ? _v : NULL);
}
inline JsonObjectConst JsonVariantConst::_as(JsonObjectConst*) const {
  return JsonObjectConst(_v && _v->t == MJ_OBJ ? _v : NULL);
}

class JsonDocument {
 public:
  JsonDocument() : _root(NULL) {
    _a.base = NULL;
    _a.cap = 0;
    _a.used = 0;
  }
  ~JsonDocument() { _release(); }
  void _release() { arenaRelease(&_a); }   // local patch: free every chunk
  JsonDocument(const JsonDocument&) = delete;
  JsonDocument& operator=(const JsonDocument&) = delete;
  JsonVariantConst operator[](const char* key) const {
    return JsonVariantConst(mjFindKey(_root, key));
  }
  // Internal: used by deserializeJson. Parses payload into the arena.
  bool _parse(const char* payload, size_t len, DeserializationError& err) {
    _release();
    _root = NULL;
    if (!payload || len == 0) {
      err = DeserializationError(DeserializationError::EmptyInput);
      return false;
    }
    if (len > (SIZE_MAX - 32768u) / 24u) {
      err = DeserializationError(DeserializationError::NoMemory);
      return false;
    }
    // Same ceiling as before (len*24 + 32 KiB, plus a little slack for chunk headers and tails),
    // but it is no longer one malloc: pieces are taken only as the parse needs them.
    size_t maxCap = len * 24 + 32768;
    _a.grow = true;
    _a.full = false;
    _a.budget = maxCap + maxCap / 8;
    MjParser q;
    q.p = payload;
    q.end = payload + len;
    q.a = &_a;
    q.fail = false;
    mcxWdtFeed();
    Mj* root = mjParseValue(&q);
    mcxWdtFeed();
    mjSkipWs(&q);
    if (q.fail || !root || q.p != q.end) {
      bool ranOut = _a.full;
      _release();
      err = DeserializationError(ranOut ? DeserializationError::NoMemory : DeserializationError::InvalidInput);
      return false;
    }
    _root = root;
    err = DeserializationError();
    return true;
  }
 private:
  Arena _a;
  Mj* _root;
};

static DeserializationError deserializeJson(JsonDocument& doc, const char* payload, size_t len) {
  DeserializationError err;
  doc._parse(payload, len, err);
  return err;
}

// ======= MINING STATE =======
static char gPubHex[131];           // 04 + 128 hex
static char gWallet[48];            // 0x + 40 hex (lowercase)
static char gMinerId[48];           // PC_ + 32 upper hex
static bool gPrivFromConfig = false;
static int64_t  gBalance = -1;      // wallet balance in subunits (1 MCX = 1000000); -1 = unknown yet
static uint32_t gLastBalanceMs = 0; // last balance poll
static bool gLlmReady = false;
#ifdef LED_BUILTIN
#define MCX_STEP_LED_PIN LED_BUILTIN
#else
#define MCX_STEP_LED_PIN 2
#endif
static bool gStepLedOn = false;
static inline void stepLedToggle() {
  gStepLedOn = !gStepLedOn;
  digitalWrite(MCX_STEP_LED_PIN, gStepLedOn ? HIGH : LOW);
}

static WebSocketsClient webSocket;

static bool     gWsUp = false;
static bool     gRegistered = false;
static int      gPhase = PH_WIFI;
static uint32_t gLastFrameMs = 0;
static uint32_t gConnectedMs = 0;
static uint32_t gRegisterSentMs = 0;
static bool     gRegisterDeferred = false;  // WS up, waiting for NTP before register
static uint32_t gRegisterWaitStartMs = 0;
static bool     gWsBegun = false;   // begin() called exactly once (see wsEnsureBegun)
static char     gNodeHost[64] = ""; // active node host (MCX_NODE_HOST)
static uint16_t gNodePort = 0;      // active node port
static uint8_t  gRegFailStreak = 0;
static bool     gConnectedSinceBegin = false; // any CONNECTED since last begin()
static uint32_t gWsBeginMs = 0;         // millis() of the current begin()
static uint32_t gLastRepickMs = 0;      // millis() of the last re-pick
static bool     gNtpOk = false;
static bool     gNtpDead = false;   // NTP unreachable: proceed without time sync (see ntpWatchdog)
static uint32_t gNtpWaitStartMs = 0;
static bool     gMazeTooBig = false;
static uint32_t gLocalGenOk = 0, gLocalGenMismatch = 0, gLocalGenFail = 0; // latest maze exceeds MAX_MAZE_DIM: wait loudly, do not reconnect-spin
static bool     gMazeAskDone = false;
static uint32_t gLastPingMs = 0;      // last uptime_ping sent

static int      gAwait = AWAIT_NONE;
static uint32_t gAwaitStartMs = 0;
static uint32_t gLastResyncMs = 0;  // last get_maze_state sent (hammer guard)
static uint8_t  gAwaitFails = 0;

// maze
static uint8_t* gCells = NULL;
static int      gCellsCap = 0;
static uint8_t* gSealed = NULL;  // 1 byte/cell: reported-sealed (tracked separately from walls)
static int      gDim = 0;
static int8_t   gCur[3]  = { 0, 0, 0 };
static int8_t   gGoal[3] = { 0, 0, 0 };
static int64_t  gNonce = 0;       // last ACCEPTED move nonce
static int64_t  gGrowth = 0;
static bool     gHasMaze = false;
static int8_t   gGhost[3] = { 0, 0, 0 }; // latest ghost cell from the node
static bool     gHasGhost = false;      // ghost known (size > 5 only)
static bool     gBfsIgnoreSealed = false; // current BFS may cross reported-sealed cells
static bool     gBfsIgnoreGhost = false;  // current BFS may cross the ghost cell
// Streamed maze (fix 1): a message's "maze" array is parsed by the
// streaming parser straight into a 1-byte-per-cell buffer instead of the
// generic JSON arena. adoptMazeArr() consumes it; clearStreamedMaze()
// drops it (called at the end of every handleMessage, so it never leaks
// into the next message).
static uint8_t* gStreamCells = NULL;
static int      gStreamDim = 0;
static bool     gStreamValid = false;

static void clearStreamedMaze() {
  if (gStreamCells) { free(gStreamCells); gStreamCells = NULL; }
  gStreamDim = 0;
  gStreamValid = false;
}

static void clearSealedSet() {
  if (gSealed && gCellsCap > 0) memset(gSealed, 0, (size_t)gCellsCap);
}

// BFS scratch
static uint8_t* gVis = NULL;
// local patch: int16 (cell index < 24^3 = 13824 < 32767, and -1), half the memory of int32
static_assert(MAX_MAZE_DIM * MAX_MAZE_DIM * MAX_MAZE_DIM < 32767, "BFS arrays are int16");
static int16_t* gPar = NULL;
static int16_t* gQue = NULL;
static int      gBfsCap = 0;

// deferred memory challenge
static bool     gChalPending = false;
static char     gChalSeedB64[64];
static uint8_t  gChalSeed[32];
static uint32_t gChalMemSize = 0;
static uint32_t gChalProduced = 0;
static uint64_t gChalCounter = 0;
static McxSha256Ctx gChalOuter;
static bool     gChalOuterInit = false;
static uint32_t gChalSeedWords[8] = {0};
static uint32_t gChalStartMs = 0;
static uint32_t gChalNextLogPct = 25;
static bool     gChalHw = false;  // HW inner hashes (probe-verified)

// deferred PoW
static bool     gPowPending = false;
static bool     gPowSolved = false;
static char     gPowSeed[160];
static int      gPowDiff = 5;
static uint64_t gPowNonce = 0;
static uint32_t gPowStartMs = 0;

// WiFi watchdog
static int      gWifiState = WIFI_ATTEMPT;
static uint32_t gWifiAttemptMs = 0;
static uint32_t gWifiBackoffMs = 0;
static uint32_t gWifiRetryAtMs = 0;

// AI learner
static float gW[AI_NF];
static float gEps = AI_EPS_START;
static float gWallHeat = 0.0f;
static int   gPrevA = -1;
static float gPrevPhi[AI_NF];
static bool  gHasPrev = false;
static int   gPrevDist = 0;
static int8_t gLlmPref = -1;
static bool  gLlmNeedScore = false;
static uint8_t gNoPathCount = 0;
static uint32_t gNextMoveMs = 0;
static uint32_t gLastHbLogMs = 0;

#if MCX_HAVE_LLM
static Model gModel;
static Scratch gScratch;
static BpeTokenizer gBpe;
static bool gModelLoaded = false, gBpeLoaded = false;
static int gLlmStagedTensors = -1;
// Owned only when loaded from LittleFS / allocated for scratch. Compile-time
// embedded assets are borrowed and must never be freed by this sketch.
static uint8_t* gLlmModelStorage = NULL;
static uint8_t* gLlmTokenizerStorage = NULL;
static uint8_t* gLlmScratchStorage = NULL;
#endif
// ======= CRYPTO IDENTITY =======
static bool deriveIdentity(const char* privHexOverride) {
  const char* hx = privHexOverride;
  if (!hx || !*hx) hx = MCX_PRIVKEY_HEX;
  if (hx && hx[0] == '0' && (hx[1] == 'x' || hx[1] == 'X')) hx += 2;  // web wallet shows 0x + 64 hex
  gPrivFromConfig = (hx && *hx);
  if (gPrivFromConfig) {
    if (!hexDecode(hx, gPriv, 32)) {
      logf_("ID", "ERROR: MCX_PRIVKEY_HEX must be exactly 64 hex chars");
      return false;
    }
  } else {
    // Keep a stable miner identity across reboots. Without this, each boot
    // generated an unprinted throwaway key, changing the wallet and miner ID.
    Preferences prefs;
    if (!prefs.begin("mcx-ident", false)) {
      logf_("ID", "ERROR: NVS unavailable; cannot persist miner identity");
      return false;
    }
    size_t stored = prefs.getBytesLength("priv");
    if (stored == sizeof(gPriv)) {
      if (prefs.getBytes("priv", gPriv, sizeof(gPriv)) != sizeof(gPriv)) {
        prefs.end();
        logf_("ID", "ERROR: stored identity read failed");
        return false;
      }
      logf_("ID", "loaded persistent identity from NVS");
    } else {
      uint8_t pubTmp[64];
      if (!uECC_make_key(pubTmp, gPriv, uECC_secp256k1())) {
        prefs.end();
        logf_("ID", "ERROR: key generation failed");
        return false;
      }
      if (prefs.putBytes("priv", gPriv, sizeof(gPriv)) != sizeof(gPriv)) {
        memset(gPriv, 0, sizeof(gPriv));
        prefs.end();
        logf_("ID", "ERROR: could not persist generated identity; refusing volatile wallet");
        return false;
      }
      logf_("ID", "generated and persisted a stable identity in NVS (private key never printed)");
    }
    prefs.end();
  }

  uint8_t pub64[64];
  if (!uECC_compute_public_key(gPriv, pub64, uECC_secp256k1())) {
    memset(gPriv, 0, sizeof(gPriv));
    logf_("ID", "ERROR: invalid secp256k1 private key");
    return false;
  }
  gPubHex[0] = '0'; gPubHex[1] = '4';
  hexEncode(pub64, 64, gPubHex + 2);

  uint8_t k[32];
  keccak256(pub64, 64, k);
  char addr[41];
  hexEncode(k + 12, 20, addr);
  char derivedWallet[48];
  snprintf(derivedWallet, sizeof(derivedWallet), "0x%s", addr);
  if (MCX_WALLET_OVERRIDE[0]) {
    char overrideLower[48];
    strncpy(overrideLower, MCX_WALLET_OVERRIDE, sizeof(overrideLower) - 1);
    overrideLower[sizeof(overrideLower) - 1] = 0;
    for (char* p = overrideLower; *p; p++) if (*p >= 'A' && *p <= 'F') *p = (char)(*p + 32);
    if (strlen(overrideLower) != 42 || strcmp(overrideLower, derivedWallet) != 0) {
      logf_("ID", "ERROR: MCX_WALLET_OVERRIDE must match the private key's derived address");
      return false;
    }
  }
  strncpy(gWallet, derivedWallet, sizeof(gWallet) - 1);
  gWallet[sizeof(gWallet) - 1] = 0;

  // Server enforces PC_ + SHA256(wallet + "_mcx_miner").hexdigest()[:32].upper()
  char idMsg[96];
  snprintf(idMsg, sizeof(idMsg), "%s_mcx_miner", gWallet);
  uint8_t idDigest[32];
  mcxSha256((const uint8_t*)idMsg, strlen(idMsg), idDigest);
  char idHex[65];
  hexEncode(idDigest, 32, idHex);
  idHex[32] = 0;
  for (int i = 0; i < 32; i++) if (idHex[i] >= 'a' && idHex[i] <= 'f') idHex[i] -= 32;
  char derivedMinerId[48];
  snprintf(derivedMinerId, sizeof(derivedMinerId), "PC_%s", idHex);
  if (MCX_MINER_ID_OVERRIDE[0]) {
    const size_t baseLen = strlen(derivedMinerId);
    if (strncmp(MCX_MINER_ID_OVERRIDE, derivedMinerId, baseLen) != 0 ||
        (MCX_MINER_ID_OVERRIDE[baseLen] != 0 && MCX_MINER_ID_OVERRIDE[baseLen] != '_') ||
        strlen(MCX_MINER_ID_OVERRIDE) >= sizeof(gMinerId)) {
      logf_("ID", "ERROR: MCX_MINER_ID_OVERRIDE must equal the derived ID or add an underscore suffix");
      return false;
    }
    strncpy(gMinerId, MCX_MINER_ID_OVERRIDE, sizeof(gMinerId) - 1);
    gMinerId[sizeof(gMinerId) - 1] = 0;
  } else {
    strncpy(gMinerId, derivedMinerId, sizeof(gMinerId) - 1);
    gMinerId[sizeof(gMinerId) - 1] = 0;
  }

  // self-test: sign + verify round trip
  char sig[129];
  bool okSign = mcxSign((const uint8_t*)"MCXESPSELFTEST", 14, sig);
  bool okVerify = false;
  if (okSign) {
    uint8_t h[32], s[64], pub64b[64];
    hexDecode(sig, s, 64);
    hexDecode(gPubHex + 2, pub64b, 64);
    mcxSha256((const uint8_t*)"MCXESPSELFTEST", 14, h);
    okVerify = uECC_verify(pub64b, h, 32, s, uECC_secp256k1()) != 0;
  }
  logf_("ID", "wallet  = %s", gWallet);
  logf_("ID", "miner_id= %s", gMinerId);
  logf_("ID", "pub     = %.24s...", gPubHex);
  logf_("ID", "sig self-test: %s", (okSign && okVerify) ? "PASS" : "FAIL");
  return okSign && okVerify;
}
// ======= BFS PATH PLANNER =======
static bool ensureMazeCap(int cells) {
  if (cells <= gCellsCap) return true;
  uint8_t* nc = (uint8_t*)realloc(gCells, (size_t)cells);
  if (!nc) return false;
  gCells = nc;
  uint8_t* ns = (uint8_t*)realloc(gSealed, (size_t)cells);
  if (!ns) return false;
  // Zero only the newly added region; the tracked sealed set for the
  // cells that already existed survives a growth.
  if (cells > gCellsCap) memset(ns + gCellsCap, 0, (size_t)(cells - gCellsCap));
  gSealed = ns;
  gCellsCap = cells;
  return true;
}

static bool ensureBfsCap(int cells) {
  if (cells <= gBfsCap) return true;
  uint8_t* nv = (uint8_t*)realloc(gVis, (size_t)cells);
  if (!nv) return false;
  gVis = nv;
  int16_t* np = (int16_t*)realloc(gPar, (size_t)cells * sizeof(int16_t));
  if (!np) return false;
  gPar = np;
  int16_t* nq = (int16_t*)realloc(gQue, (size_t)cells * sizeof(int16_t));
  if (!nq) return false;
  gQue = nq;
  gBfsCap = cells;
  return true;
}

// local patch: once the heap is too fragmented to grow the maze buffers, reconnecting never
// helps (observed: endless "alloc failed for 3375 cells" loop). A restart gives a clean heap.
static uint8_t gMazeAllocFails = 0;
static void mazeAllocFailed(int cells) {
  logf_("MAZE", "alloc failed for %d cells (heap %u, largest block %u)", cells,
        (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  if (++gMazeAllocFails >= 3) {
    logf_("MAZE", "heap too fragmented for this maze - restarting to recover");
    delay(300);
    ESP.restart();
  }
}

static inline int cellIdx(int x, int y, int z) { return (z * gDim + y) * gDim + x; }

static inline bool inBounds(int x, int y, int z) {
  return x >= 0 && y >= 0 && z >= 0 && x < gDim && y < gDim && z < gDim;
}

// Reported-sealed cells are tracked separately from base walls (gSealed):
// the node bakes them into the maze arrays it sends, but validates moves
// against the base maze only (SEAL-1 — the PC miner probes and learns the
// same). BFS treats them as walls normally, and as open only in the
// sealed-in fallback (miningTick) — crossing one is how a sealed-in miner
// recovers instead of stalling forever.
static inline bool isSealedCell(int x, int y, int z) {
  return gSealed != NULL && inBounds(x, y, z) && gSealed[cellIdx(x, y, z)] != 0;
}

static inline void clearBfsModes() {
  gBfsIgnoreGhost = false;
  gBfsIgnoreSealed = false;
}

// Ghost cell from the node: the ghost chases the miner, so BFS must route
// around it instead of through it. Never block the miner's own cell or the
// goal cell: a stale ghost report (or the ghost standing on us / on the
// goal) must not make BFS report "no path" from where we already stand
// or to where we must go.
static inline bool isGhostCell(int x, int y, int z) {
  if (!gHasGhost || gBfsIgnoreGhost) return false;
  if (x != gGhost[0] || y != gGhost[1] || z != gGhost[2]) return false;
  if (x == gCur[0] && y == gCur[1] && z == gCur[2]) return false;
  if (x == gGoal[0] && y == gGoal[1] && z == gGoal[2]) return false;
  return true;
}

static inline bool isOpen(int x, int y, int z) {
  if (!inBounds(x, y, z)) return false;
  if (gCells[cellIdx(x, y, z)] == 0) return !isGhostCell(x, y, z);
  // Reported-sealed cell: a wall in the local copy, but crossable as a
  // last resort (fallback BFS only) — the node accepts the move.
  if (gBfsIgnoreSealed && isSealedCell(x, y, z)) return !isGhostCell(x, y, z);
  return false;
}

// BFS from s to g. Returns: 1 = first step found (out = next cell),
// 0 = s == g, -1 = unreachable.
static int bfsFirstStep(const int8_t s[3], const int8_t g[3], int out[3]) {
  int cells = gDim * gDim * gDim;
  if (s[0] == g[0] && s[1] == g[1] && s[2] == g[2]) return 0;
  if (!isOpen(g[0], g[1], g[2]) || !isOpen(s[0], s[1], s[2])) return -1;
  memset(gVis, 0, (size_t)cells);
  memset(gPar, 0xFF, (size_t)cells * sizeof(int16_t));   // -1
  int head = 0, tail = 0;
  int si = cellIdx(s[0], s[1], s[2]);
  int gi = cellIdx(g[0], g[1], g[2]);
  gQue[tail++] = si;
  gVis[si] = 1;
  gPar[si] = -1;
  bool found = false;
  while (head < tail) {
    int ci = gQue[head++];
    if (ci == gi) { found = true; break; }
    int cz = ci / (gDim * gDim);
    int rem = ci % (gDim * gDim);
    int cy = rem / gDim, cx = rem % gDim;
    for (int d = 0; d < 6; d++) {
      int nx = cx + kDirDx[d], ny = cy + kDirDy[d], nz = cz + kDirDz[d];
      if (!isOpen(nx, ny, nz)) continue;
      int ni = cellIdx(nx, ny, nz);
      if (gVis[ni]) continue;
      gVis[ni] = 1;
      gPar[ni] = ci;
      gQue[tail++] = ni;
    }
  }
  if (!found) return -1;
  // walk back from goal to the cell right after s
  int node = gi;
  while (gPar[node] != si && gPar[node] != -1) node = gPar[node];
  if (gPar[node] != si) return -1;
  out[0] = node % gDim;
  out[1] = (node / gDim) % gDim;
  out[2] = node / (gDim * gDim);
  return 1;
}
// ======= AI =======
static void computeOpen(int open[6]) {
  for (int d = 0; d < 6; d++)
    open[d] = isOpen(gCur[0] + kDirDx[d], gCur[1] + kDirDy[d], gCur[2] + kDirDz[d]) ? 1 : 0;
}

static void aiFeatures(const int open[6], int a, float phi[AI_NF]) {
  memset(phi, 0, sizeof(float) * AI_NF);
  phi[a] = 1.0f;                                   // 0..5   one-hot
  if (open[a]) phi[6 + a] = 1.0f;                  // 6..11  open
  int dx = gGoal[0] - gCur[0];
  int dy = gGoal[1] - gCur[1];
  int dz = gGoal[2] - gCur[2];
  int dot = dx * kDirDx[a] + dy * kDirDy[a] + dz * kDirDz[a];
  phi[12 + a] = dot > 0 ? 1.0f : (dot < 0 ? -0.5f : 0.0f);   // 12..17 toward goal
  phi[18] = gWallHeat;                            // 18     recent wall heat
  int oc = 0;
  for (int i = 0; i < 6; i++) if (open[i]) oc++;
  phi[19] = oc / 6.0f;                            // 19     openness
  phi[20] = 1.0f;                                 // 20     bias
  phi[21] = (gLlmPref >= 0 && a == gLlmPref) ? 1.0f : 0.0f;  // 21 LLM prior
}

static float aiQ(const float phi[AI_NF]) {
  float q = 0;
  for (int i = 0; i < AI_NF; i++) q += gW[i] * phi[i];
  return q;
}

// pick direction: BFS step normally, epsilon-greedy learner override, else
// best open learner action if BFS is blocked.
static int aiChoose(int bfsDir, const int open[6]) {
  bool explore = ((int)(esp_random() % 10000) < (int)(gEps * 10000.0f));
  if (explore) {
    float best = -1e30f; int bestA = -1;
    float phi[AI_NF];
    for (int d = 0; d < 6; d++) {
      if (!open[d]) continue;
      aiFeatures(open, d, phi);
      float q = aiQ(phi);
      if (q > best) { best = q; bestA = d; }
    }
    if (bestA >= 0) return bestA;
  }
  if (bfsDir >= 0 && open[bfsDir]) return bfsDir;
  // BFS blocked: learner picks among open cells (exploration to find paths
  // after maze growth/sealing).
  float best = -1e30f; int bestA = -1;
  float phi[AI_NF];
  for (int d = 0; d < 6; d++) {
    if (!open[d]) continue;
    aiFeatures(open, d, phi);
    float q = aiQ(phi);
    if (q > best) { best = q; bestA = d; }
  }
  return bestA;
}

static void aiLearn(float reward, bool terminal, const int openNext[6]) {
  if (!gHasPrev) return;
  gHasPrev = false;
  float target = reward;
  if (!terminal) {
    float best = -1e30f;
    float phi[AI_NF];
    for (int d = 0; d < 6; d++) {
      if (!openNext[d]) continue;
      aiFeatures(openNext, d, phi);
      float q = aiQ(phi);
      if (q > best) best = q;
    }
    if (best > -1e29f) target += AI_GAMMA * best;
  }
  float err = target - aiQ(gPrevPhi);
  if (err > 4.0f) err = 4.0f;
  if (err < -4.0f) err = -4.0f;
  for (int i = 0; i < AI_NF; i++) {
    gW[i] += AI_LEARNING_RATE * err * gPrevPhi[i];
    if (gW[i] > 4.0f) gW[i] = 4.0f;
    if (gW[i] < -4.0f) gW[i] = -4.0f;
  }
  if (gEps > AI_EPS_MIN) {
    gEps *= AI_EPS_DECAY;
    if (gEps < AI_EPS_MIN) gEps = AI_EPS_MIN;
  }
}

static int manhattan(const int8_t a[3], const int8_t b[3]) {
  int dx = a[0] - b[0]; if (dx < 0) dx = -dx;
  int dy = a[1] - b[1]; if (dy < 0) dy = -dy;
  int dz = a[2] - b[2]; if (dz < 0) dz = -dz;
  return dx + dy + dz;
}

// ── esp32-ai LLM scorer ─────────────────────────────────────────────────────
#if MCX_HAVE_LLM
static void* llmPsramAlloc(size_t n) {
  if (n == 0) return NULL;
  if (psramFound()) {
    void* p = heap_caps_malloc(n, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (p) return p;
  }
  // Only tiny buffers may fall back to internal RAM. Large model/scratch
  // allocations can starve networking and trigger the watchdog on no-PSRAM boards.
  if (n <= 64u * 1024u) return heap_caps_malloc(n, MALLOC_CAP_8BIT);
  return NULL;
}

static void llmCleanupFailedInit() {
  if (gLlmScratchStorage) { heap_caps_free(gLlmScratchStorage); gLlmScratchStorage = NULL; }
  if (gLlmTokenizerStorage) { heap_caps_free(gLlmTokenizerStorage); gLlmTokenizerStorage = NULL; }
  if (gLlmModelStorage) { heap_caps_free(gLlmModelStorage); gLlmModelStorage = NULL; }
  memset(&gModel, 0, sizeof(gModel));
  memset(&gScratch, 0, sizeof(gScratch));
  memset(&gBpe, 0, sizeof(gBpe));
  gModelLoaded = false;
  gBpeLoaded = false;
  gLlmStagedTensors = -1;
  gLlmReady = false;
}

static bool llmInit() {
  const uint8_t* modelBase = NULL;
  size_t modelLen = 0;
  const uint8_t* tokBase = NULL;
  size_t tokLen = 0;

#ifdef MCX_MODEL_IMAGE
  modelBase = MCX_MODEL_IMAGE;
  modelLen = MCX_MODEL_IMAGE_LEN;
#endif
#ifdef MCX_TOKENIZER_IMAGE
  tokBase = MCX_TOKENIZER_IMAGE;
  tokLen = MCX_TOKENIZER_IMAGE_LEN;
#endif

  mcxWdtFeed();
  if ((!modelBase || !tokBase) && !psramFound()) {
    // No PSRAM: llmPsramAlloc() already refuses model/scratch-sized
    // allocations, so probing LittleFS here can only hang setup (mount
    // scan on a wrong/blank partition) for assets that could never load.
    logf_("LLM", "no PSRAM + no embedded assets - learner only (LittleFS probe skipped)");
    llmCleanupFailedInit(); return false;
  }
  if ((!modelBase || !tokBase) && LittleFS.begin(false)) {
    mcxWdtFeed();
    // Never format LittleFS automatically: that could erase model/tokenizer
    // assets after a transient mount error. Mount failures degrade to learner-only mode.
    if (!modelBase) {
      File f = LittleFS.open(AI_MODEL_FS_PATH, "r");
      if (f) {
        size_t n = f.size();
        if (n == 0 || n > 32u * 1024u * 1024u) {
          logf_("LLM", "model size invalid (%u bytes); LLM disabled", (unsigned)n);
        } else {
          uint8_t* buf = (uint8_t*)llmPsramAlloc(n);
          if (buf && f.read(buf, n) == n) {
            modelBase = buf; modelLen = n; gLlmModelStorage = buf;
          } else {
            if (buf) heap_caps_free(buf);
            logf_("LLM", "model read failed (%s)", AI_MODEL_FS_PATH);
          }
        }
        f.close();
      }
    }
    if (!tokBase) {
      File f = LittleFS.open(AI_TOKENIZER_FS_PATH, "r");
      if (f) {
        size_t n = f.size();
        if (n == 0 || n > 4u * 1024u * 1024u) {
          logf_("LLM", "tokenizer size invalid (%u bytes); LLM disabled", (unsigned)n);
        } else {
          uint8_t* buf = (uint8_t*)llmPsramAlloc(n);
          if (buf && f.read(buf, n) == n) {
            tokBase = buf; tokLen = n; gLlmTokenizerStorage = buf;
          } else {
            if (buf) heap_caps_free(buf);
            logf_("LLM", "tokenizer read failed (%s)", AI_TOKENIZER_FS_PATH);
          }
        }
        f.close();
      }
    }
  }

  (void)modelLen; (void)tokLen;

  if (!modelBase || !tokBase) {
    logf_("LLM", "no model/tokenizer assets - built-in learner only "
                  "(see header: mcx_ai_assets.h or LittleFS)");
    llmCleanupFailedInit(); return false;
  }

  memset(&gModel, 0, sizeof(gModel));
  int rc = llm_load(modelBase, modelLen, &gModel);
  if (rc != 0) {
    logf_("LLM", "llm_load failed rc=%d (magic PLE expected)", rc);
    llmCleanupFailedInit(); return false;
  }
  if (bpe_tokenizer_load(tokBase, tokLen, &gBpe) != 0) {
    logf_("LLM", "BTK1 tokenizer load failed");
    llmCleanupFailedInit(); return false;
  }
  if (gBpe.active_vocab > (uint32_t)gModel.c.vocab ||
      gBpe.active_vocab > (uint32_t)gModel.out_vocab) {
    logf_("LLM", "tokenizer vocab (%u) exceeds model input/output vocab (%d/%d)",
          (unsigned)gBpe.active_vocab, gModel.c.vocab, gModel.out_vocab);
    llmCleanupFailedInit(); return false;
  }

  int D = gModel.c.dim, L = gModel.c.n_layers, P = gModel.c.ple_dim;
  int F = gModel.c.ffn, S = gModel.c.seq_len, V = gModel.out_vocab;
  size_t floats =
      (size_t)D +          /*x*/     (size_t)D +          /*h*/
      (size_t)3 * D +      /*qkv*/   (size_t)D +          /*att*/
      (size_t)F +          /*g1*/    (size_t)(F > P ? F : P) +   /*g2*/
      (size_t)2 * L * P +  /*ple + tmpP*/
      (size_t)(L * P > D ? L * P : D) +                   /*trow*/
      (size_t)V +          /*logits*/(size_t)S +          /*scores*/
      (size_t)2 * L * S * D;                              /*kcache + vcache*/
  if (floats > SIZE_MAX / sizeof(float) || floats * sizeof(float) > 16u * 1024u * 1024u) {
    logf_("LLM", "scratch requirement exceeds ESP safety cap; learner-only mode");
    llmCleanupFailedInit(); return false;
  }
  uint8_t* mem = (uint8_t*)llmPsramAlloc(floats * sizeof(float));
  if (!mem) {
    logf_("LLM", "scratch alloc failed (%u bytes)", (unsigned)(floats * sizeof(float)));
    llmCleanupFailedInit(); return false;
  }
  gLlmScratchStorage = mem;
  float* f = (float*)mem;
  gScratch.x = f; f += D;
  gScratch.h = f; f += D;
  gScratch.qkv = f; f += 3 * D;
  gScratch.att = f; f += D;
  gScratch.g1 = f; f += F;
  gScratch.g2 = f; f += (F > P ? F : P);
  gScratch.ple = f; f += (size_t)L * P;
  gScratch.tmpP = f; f += (size_t)L * P;
  gScratch.trow = f; f += (L * P > D ? L * P : D);
  gScratch.logits = f; f += V;
  gScratch.scores = f; f += S;
  gScratch.kcache = f; f += (size_t)L * S * D;
  gScratch.vcache = f;   /* L*S*D remain */

#if AI_LLM_INT8
  if (psramFound()) {
    gLlmStagedTensors = llm_stage_core_int8_alloc(&gModel, llmPsramAlloc);
    logf_("LLM", "int8 staging: %d/%d tensors", gLlmStagedTensors,
          llm_core_stage_count(&gModel));
  }
#endif

  gModelLoaded = gBpeLoaded = true;
  logf_("LLM", "READY: D=%d L=%d H=%d F=%d P=%d S=%d V=%d scratch=%uKB%s",
        D, L, gModel.c.n_heads, F, P, S, V,
        (unsigned)(floats * sizeof(float) / 1024),
        psramFound() ? " (PSRAM)" : "");
  return true;
}

static float llmTokenLogProb(const float* logits, int vocab, int token) {
  if (!logits || vocab <= 0 || token < 0 || token >= vocab) return -INFINITY;
  float mx = logits[0];
  for (int i = 1; i < vocab; ++i) if (logits[i] > mx) mx = logits[i];
  double sum = 0.0;
  for (int i = 0; i < vocab; ++i) sum += exp((double)logits[i] - (double)mx);
  if (!(sum > 0.0) || !isfinite(sum)) return -INFINITY;
  return (float)((double)logits[token] - (double)mx - log(sum));
}

static int llmScoreDirections() {
  if (!gLlmReady || !gModelLoaded || !gBpeLoaded) return -1;
  const int S = gModel.c.seq_len, V = gModel.out_vocab;
  if (S < 4 || V <= 0) return -1;
  uint16_t ids[256];
  int promptN = bpe_encode_ascii(&gBpe, AI_LLM_PROMPT, ids, 256);
  if (promptN < 1) { logf_("LLM", "prompt tokenize failed rc=%d", promptN); return -1; }
  if (promptN > S - 2) promptN = S - 2;
  if (promptN < 1) return -1;
  for (int p = 0; p < promptN; p++) {
    if ((int)ids[p] >= gModel.c.vocab) return -1;
    llm_forward(&gModel, ids[p], p, &gScratch);
    if ((p & 3) == 0) esp_task_wdt_reset();
  }
  // At this point logits are P(next token | prompt). Score each full direction
  // tokenization by log-probability, not by reading logits AFTER feeding the
  // same candidate token (the previous implementation scored the wrong token).
  float bestScore = -INFINITY;
  int bestDir = -1;
  uint32_t t0 = millis();
  for (int d = 0; d < 6; d++) {
    char cand[16];
    snprintf(cand, sizeof(cand), " %s", kDirName[d]);
    uint16_t cid[8];
    int cn = bpe_encode_ascii(&gBpe, cand, cid, 8);
    if (cn <= 0 || promptN + cn >= S) continue;
    bool idsOk = true;
    for (int i = 0; i < cn; ++i) if ((int)cid[i] >= V || (int)cid[i] >= gModel.c.vocab) idsOk = false;
    if (!idsOk) continue;
    float score = 0.0f;
    for (int i = 0; i < cn; ++i) {
      const float* logits = gScratch.logits;
      score += llmTokenLogProb(logits, V, (int)cid[i]);
      if (i + 1 < cn) llm_forward(&gModel, (int)cid[i], promptN + i, &gScratch);
      esp_task_wdt_reset();
    }
    score /= (float)cn;
    if (isfinite(score) && score > bestScore) { bestScore = score; bestDir = d; }
    // Restore only the prompt KV state on the next candidate by replaying it.
    // Replaying is cheap relative to a decode and prevents candidate contamination.
    for (int p = 0; p < promptN; ++p) { llm_forward(&gModel, ids[p], p, &gScratch); mcxWdtFeed(); }
  }
  logf_("LLM", "direction prior -> %s (mean logp %.3f, %lums)",
        bestDir >= 0 ? kDirName[bestDir] : "none", (double)bestScore,
        (unsigned long)(millis() - t0));
  return bestDir;
}
#endif  // MCX_HAVE_LLM
// ======= WS PROTOCOL SENDING =======
static bool wsSend(const char* json, size_t len) {
  if (!json || len == 0 || len > MCX_MAX_JSON_BYTES || !gWsUp) return false;
  if (!mcxValidUtf8((const uint8_t*)json, len)) {
    logf_("TX", "refusing malformed UTF-8 JSON frame (len=%u)", (unsigned)len);
    return false;
  }
#if defined(WEBSOCKETS_MAX_DATA_SIZE)
  if (len > (size_t)WEBSOCKETS_MAX_DATA_SIZE) {
    logf_("TX", "frame %u exceeds installed WebSockets library limit %u; patch library or chunk protocol",
          (unsigned)len, (unsigned)WEBSOCKETS_MAX_DATA_SIZE);
    return false;
  }
#endif
  bool ok = webSocket.sendTXT((uint8_t*)json, len);
  if (!ok) logf_("TX", "sendTXT failed (len=%u)", (unsigned)len);
  return ok;
}

static void sendRegister() {
  gRegisterDeferred = false;
  char authMsg[128];
  int64_t ts = (int64_t)time(nullptr);
  snprintf(authMsg, sizeof(authMsg), "%s%s%lld", gMinerId, gWallet, (long long)ts);
  char sig[129];
  if (!mcxSign((const uint8_t*)authMsg, strlen(authMsg), sig)) {
    logf_("REG", "sign failed");
    return;
  }
  char out[1024];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"register\",\"miner_id\":\"%s\",\"wallet\":\"%s\","
      "\"public_key\":\"%s\",\"signature\":\"%s\",\"timestamp\":%lld,"
      "\"miner_type\":\"pc\",\"maze_id\":\"%s\",\"block_signing_pub\":\"%s\"}",
      gMinerId, gWallet, gPubHex, sig, (long long)ts, gPubHex, gPubHex);
  if (n <= 0 || n >= (int)sizeof(out)) {
    logf_("REG", "register JSON construction failed");
    return;
  }
  if (!wsSend(out, (size_t)n)) {
    logf_("REG", "register not queued; will retry after reconnect");
    return;
  }
  gRegisterSentMs = millis();
  gPhase = PH_REGISTER;
  logf_("REG", "register sent (ts=%lld bytes=%d)", (long long)ts, n);
}

// Keepalive while registered: refreshes the node's last_ping (miner
// dropped after 60s idle) and maze updatedat (PoG eligibility). Any
// authenticated message refreshes last_ping server-side, but during
// idle stretches (maze wait, long PoW, resync) nothing else flows.
static void sendUptimePing(uint32_t now) {
  char out[192];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"uptime_ping\",\"miner_id\":\"%s\",\"uptime_seconds\":%lu}",
      gMinerId, (unsigned long)(now / 1000));
  if (n > 0 && n < (int)sizeof(out) && wsSend(out, (size_t)n)) gLastPingMs = now;
}

// miner_drawing: tell the node this miner is drawing (generating) its
// maze locally; node logs it, lottery eligibility unchanged.
static void sendMinerDrawing(bool drawing, int size) {
  char out[320];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"miner_drawing\",\"miner_id\":\"%s\",\"maze_id\":\"%s\","
      "\"size\":%d,\"drawing\":%s}",
      gMinerId, gPubHex, size, drawing ? "true" : "false");
  if (n > 0 && n < (int)sizeof(out)) wsSend(out, (size_t)n);
}

static void pingTick(uint32_t now) {
  if (!gWsUp || !gRegistered) return;
  if ((now - gLastPingMs) >= UPTIME_PING_INTERVAL_MS) sendUptimePing(now);
}

// MCX balance: 1 MCX = 1,000,000 subunits. Formats "12.345678 MCX".
static void formatMcx(int64_t sub, char* out, size_t n) {
  if (sub < 0) sub = 0;
  snprintf(out, n, "%lld.%06lld MCX", (long long)(sub / 1000000), (long long)(sub % 1000000));
}

// Ask the node for this wallet's live balance (WS "get_balance" ->
// "balance"). Polled every BALANCE_POLL_MS while registered, so the serial
// log always shows the real on-chain figure.
static void sendBalanceRequest(uint32_t now) {
  if (!gWsUp || !gRegistered) return;
  char out[128];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"get_balance\",\"wallet\":\"%s\"}", gWallet);
  if (n > 0 && n < (int)sizeof(out) && wsSend(out, (size_t)n)) gLastBalanceMs = now;
}

static void balanceTick(uint32_t now) {
  if (!gWsUp || !gRegistered) return;
  if ((now - gLastBalanceMs) >= BALANCE_POLL_MS) sendBalanceRequest(now);
}

// MCXPOGMOVEV1 canonical auth — byte-identical to
// PoGConsensus._move_auth_bytes (json.dumps sort_keys compact ASCII). The
// transmitted direction is always one of six hard-coded ASCII tokens; no LLM
// free-form text is ever copied into a node command.
static bool sendMove(int dirIdx) {
  if (dirIdx < 0 || dirIdx >= 6 || !gWsUp || !gRegistered) return false;
  char auth[512];
  int n = snprintf(auth, sizeof(auth),
      "{\"chainid\":%d,\"direction\":\"%s\",\"domain\":\"MCXPOGMOVEV1\","
      "\"mazeid\":\"%s\",\"mazeversion\":%lld,\"minerid\":\"%s\",\"movenonce\":%lld}",
      MCX_CHAIN_ID, kDirName[dirIdx], gPubHex, (long long)gGrowth,
      gMinerId, (long long)(gNonce + 1));
  if (n <= 0 || n >= (int)sizeof(auth)) return false;
  char sig[129];
  if (!mcxSign((const uint8_t*)auth, (size_t)n, sig)) return false;
  char out[768];
  n = snprintf(out, sizeof(out),
      "{\"type\":\"maze_move\",\"miner_id\":\"%s\",\"maze_id\":\"%s\","
      "\"direction\":\"%s\",\"signature\":\"%s\",\"move_nonce\":%lld}",
      gMinerId, gPubHex, kDirName[dirIdx], sig, (long long)(gNonce + 1));
  if (n <= 0 || n >= (int)sizeof(out)) return false;
  // The node accepts exactly these ASCII directions. Do not let a corrupted
  // enum/index, non-ASCII byte, or format truncation become a strange wire value.
  bool directionKnown = false;
  for (int i = 0; i < 6; ++i) if (strcmp(kDirName[dirIdx], kDirName[i]) == 0) directionKnown = true;
  if (!directionKnown) return false;
  for (int i = 0; i < n; ++i) {
    const unsigned char c = (unsigned char)out[i];
    if (c < 0x20 || c > 0x7E) {
      logf_("TX", "refusing non-ASCII maze_move byte at offset %d (0x%02x)", i, (unsigned)c);
      return false;
    }
  }
  if (!wsSend(out, (size_t)n)) return false;
  // These are deliberately only the protocol's ASCII enum and counter—not the
  // private key or signature. This makes a serial report of "????" traceable
  // without dumping authentication material.
  logf_("TX", "maze_move queued direction=%s nonce=%lld bytes=%d",
        kDirName[dirIdx], (long long)(gNonce + 1), n);
  return true;
}

static void sendGetMazeState() {
  if (gAwait == AWAIT_MAZE_STATE) return;  // one outstanding request only
  char out[384];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"get_maze_state\",\"miner_id\":\"%s\",\"maze_id\":\"%s\"}",
      gMinerId, gPubHex);
  if (n <= 0 || n >= (int)sizeof(out) || !wsSend(out, (size_t)n)) return;
  gAwait = AWAIT_MAZE_STATE;
  gAwaitStartMs = millis();
}

static void requestResync(const char* why) {
  if (gAwait == AWAIT_MAZE_STATE) return;
  // Hammer guard (run-1 bug #9: resyncs 2-7 ms apart tripped the node's
  // rate limiter): at most one get_maze_state per RESYNC_MIN_INTERVAL_MS.
  uint32_t now = millis();
  if (gLastResyncMs != 0 && (now - gLastResyncMs) < RESYNC_MIN_INTERVAL_MS) return;
  gLastResyncMs = now;
  logf_("SYNC", "resync: %s", why);
  gAwait = AWAIT_NONE;
  sendGetMazeState();
}

static void sendWallSolve() {
  char out[384];
  int n = snprintf(out, sizeof(out),
      "{\"type\":\"wall_hit_solve\",\"miner_id\":\"%s\",\"maze_id\":\"%s\",\"nonce\":%llu}",
      gMinerId, gPubHex, (unsigned long long)gPowNonce);
  if (n <= 0 || n >= (int)sizeof(out) || !wsSend(out, (size_t)n)) {
    requestResync("wall solve send failed");
    return;
  }
  gAwait = AWAIT_POW;
  gAwaitStartMs = millis();
}

// Single reconnect mechanism: ordinary TCP/handshake failures are retried
// by the WebSockets client library itself (setReconnectInterval in setup).
// doReconnect() only resets APPLICATION state and drops the socket via
// disconnect(); the library then redials after its interval. It must NEVER
// call begin(): begin() zeroes the library's _lastConnectionFail timestamp,
// so with a long interval every begin() re-arms the full wait and the client
// never dials TCP (the observed never-CONNECTED stall). begin() runs exactly
// once in wsEnsureBegun().
static void doReconnect(const char* why) {
  logf_("WS", "reconnect (%s): app state reset, library retry owns redial", why);
  gWsUp = false;
  gRegistered = false;
  gRegisterSentMs = 0;
  gRegisterDeferred = false;
  gHasMaze = false;
  gHasGhost = false;
  clearSealedSet();
  gAwait = AWAIT_NONE;
  gChalPending = false;
  gChalStartMs = 0;
  gChalHw = false;
  mcxChalHwRelease();
  if (gChalOuterInit) { ((void)0); gChalOuterInit = false; }
  gPowPending = false;
  gPowSolved = false;
  gHasPrev = false;
  gMazeAskDone = false;
  gPhase = PH_WS;
  webSocket.disconnect();
}

static void pickConfiguredNode() {
  strncpy(gNodeHost, MCX_NODE_HOST, sizeof(gNodeHost) - 1);
  gNodeHost[sizeof(gNodeHost) - 1] = '\0';
  gNodePort = MCX_NODE_PORT;
}

// Begin the WS client on the current gNodeHost/gNodePort. Called once;
// begin() re-arms the library's reconnect timer, which owns redial.
static void wsBeginCurrent() {
  IPAddress ip;
  mcxWdtFeed();
  if (WiFi.hostByName(gNodeHost, ip)) {
    logf_("WS", "begin %s:%d/ws (resolved %s)", gNodeHost, (int)gNodePort,
          ip.toString().c_str());
  } else {
    logf_("WS", "begin %s:%d/ws (DNS pending here; library resolves per attempt)",
          gNodeHost, (int)gNodePort);
  }
  webSocket.begin(gNodeHost, gNodePort, "/ws");
  gWsBegun = true;
  gWsBeginMs = millis();
  gConnectedSinceBegin = false;
  if (gPhase != PH_CHALLENGE) gPhase = PH_REGISTER;
}

// Called when WiFi is up. Begins the client once on the configured
// node (MCX_NODE_HOST, seed IP by default); the library's own redial
// owns reconnects. NTP must NOT delay this: it never gated the TCP
// client, and it no longer gates REGISTER either — a dead NTP path can
// never leave the client permanently uninitialized.
static void wsEnsureBegun() {
  if (gWsBegun) return;
  if (WiFi.status() != WL_CONNECTED) return;
  pickConfiguredNode();
  logf_("WS", "using configured node %s:%d", gNodeHost, (int)gNodePort);
  wsBeginCurrent();
}
// local patch (memory): incremental SHA-256 fed by OutBuf's sink, so the canonical text is never held whole.
static void blkHashSink(void* ctx, const char* p, size_t n) {
  mcxWdtFeed();
  McxSha256Ctx* c = (McxSha256Ctx*)ctx;
  mcxSha256Update(c, (const unsigned char*)p, n);
}
static void blkHashStart(McxSha256Ctx* c) {
  mcxSha256Init(c);
}
static void blkHashFinish(McxSha256Ctx* c, uint8_t out[32]) {
  mcxSha256Final(c, out);
  ((void)0);
}

// local patch (diagnostic): byte size of the object/array that starts at payload[v] ('{' or '['),
// string-aware, brackets included. 0 if it is not closed inside the frame.
static size_t frameContainerSize(const char* payload, size_t len, size_t v) {
  int depth = 0;
  bool inStr = false;
  for (size_t e = v; e < len; e++) {
    char c = payload[e];
    if (inStr) {
      if (c == '\\') { e++; continue; }
      if (c == '"') inStr = false;
      continue;
    }
    if (c == '"') { inStr = true; continue; }
    if (c == '[' || c == '{') depth++;
    else if (c == ']' || c == '}') { if (--depth == 0) return e + 1 - v; }
  }
  return 0;
}

// local patch (diagnostic): list the object keys of a JSON frame with their byte offsets (first
// occurrence of each name) and, for an object/array value, its size in brackets: key@offset[size].
// Shows where the bytes of a big frame are.
static void dumpFrameKeys(const char* tag, const char* payload, size_t len) {
  char line[240];
  size_t ln = 0;
  uint32_t seen[48];
  int nseen = 0;
  line[0] = 0;
  size_t i = 0;
  while (i < len && nseen < 48) {
    if (payload[i] != '"') { i++; continue; }
    size_t j = i + 1;
    while (j < len && payload[j] != '"') { if (payload[j] == '\\') j++; j++; }
    if (j >= len) break;
    size_t klen = j - (i + 1);
    size_t k = j + 1;
    while (k < len && payload[k] == ' ') k++;
    if (k < len && payload[k] == ':' && klen > 0 && klen <= 24) {
      uint32_t h = 2166136261u;
      for (size_t t = 0; t < klen; t++) { h ^= (uint8_t)payload[i + 1 + t]; h *= 16777619u; }
      bool dup = false;
      for (int t = 0; t < nseen; t++) if (seen[t] == h) { dup = true; break; }
      if (!dup) {
        seen[nseen++] = h;
        char piece[56];
        size_t v = k + 1;
        while (v < len && (payload[v] == ' ' || payload[v] == '\n' || payload[v] == '\t' || payload[v] == '\r')) v++;
        size_t csz = (v < len && (payload[v] == '[' || payload[v] == '{')) ? frameContainerSize(payload, len, v) : 0;
        int pn = csz
            ? snprintf(piece, sizeof(piece), "%.*s@%u[%u] ", (int)klen, payload + i + 1, (unsigned)i, (unsigned)csz)
            : snprintf(piece, sizeof(piece), "%.*s@%u ", (int)klen, payload + i + 1, (unsigned)i);
        if (pn > 0 && (size_t)pn < sizeof(piece)) {
          if (ln + (size_t)pn >= sizeof(line)) { logf_(tag, "keys: %s", line); ln = 0; line[0] = 0; }
          memcpy(line + ln, piece, (size_t)pn + 1);
          ln += (size_t)pn;
        }
      }
    }
    i = j + 1;
  }
  if (ln) logf_(tag, "keys: %s", line);
}

// local patch (diagnostic): one allocation-free pass over a JSON frame. Counts objects, arrays,
// strings (keys included) and other scalars, the depth, and "flat_array_bytes": bytes that sit in
// arrays holding no object at any depth (outermost such arrays only). Those could be kept as a text
// span instead of a node tree, so this is how much memory that idea would save.
static void dumpFrameShape(const char* tag, const char* p, size_t n) {
  enum { MAXD = 24 };
  size_t start[MAXD], inner[MAXD];
  bool isArr[MAXD], hasObj[MAXD];
  int d = -1, maxd = 0;
  uint32_t objs = 0, arrs = 0, strs = 0, scal = 0;
  size_t flat = 0;
  bool inScalar = false, overflow = false;
  for (size_t i = 0; i < n; i++) {
    char c = p[i];
    if (c == '"') {
      size_t j = i + 1;
      while (j < n && p[j] != '"') { if (p[j] == '\\') j++; j++; }
      strs++; i = j; inScalar = false;
      continue;
    }
    if (c == '{' || c == '[') {
      inScalar = false;
      if (d + 1 >= MAXD) { overflow = true; break; }
      ++d;
      start[d] = i; isArr[d] = (c == '['); hasObj[d] = false; inner[d] = 0;
      if (c == '{') objs++; else arrs++;
      if (d + 1 > maxd) maxd = d + 1;
      continue;
    }
    if (c == '}' || c == ']') {
      inScalar = false;
      if (d < 0) break;
      size_t span = i + 1 - start[d];
      bool arr = isArr[d];
      size_t acct = inner[d];                       // bytes of flat arrays already counted inside
      bool ho = hasObj[d] || !arr;                  // an object, or an array that holds one
      if (arr && !hasObj[d]) { flat += span - acct; acct = span; }
      d--;
      if (d >= 0) { inner[d] += acct; if (ho) hasObj[d] = true; }
      continue;
    }
    if (c == ' ' || c == ',' || c == ':' || c == '\n' || c == '\r' || c == '\t') { inScalar = false; continue; }
    if (!inScalar) { scal++; inScalar = true; }
  }
  logf_(tag, "shape: len=%u objs=%u arrs=%u strs=%u scalars=%u maxdepth=%d flat_array_bytes=%u%s",
        (unsigned)n, (unsigned)objs, (unsigned)arrs, (unsigned)strs, (unsigned)scal, maxd,
        (unsigned)flat, overflow ? " (nesting too deep, partial)" : "");
}

// ======= BLOCK SIGNING =======
// Matches _embedded_sign_block(): inject producer_pub FIRST, hash = sha256 of
// canonical JSON minus {hash, signature, pqc_signature, finalized}, then
// signature = sign_bytes(priv, bytes.fromhex(hash)).
struct BlkSend { bool ok = true; uint32_t startMs = 0; };
static void blkWsSink(void* c, const char* p, size_t n) {
  BlkSend* b = (BlkSend*)c;
  mcxWdtFeed();
  if (b->ok && (uint32_t)(millis() - b->startMs) > 15000u) b->ok = false;
  if (b->ok && !webSocket.writeFrameData((const uint8_t*)p, n)) b->ok = false;
}

static void handleProduceBlock(const char* payload, size_t len) {
  if (!payload || len == 0 || len > MCX_MAX_JSON_BYTES) {
    logf_("BLK", "invalid produce_block frame size=%u", (unsigned)len);
    return;
  }
  if (len > (SIZE_MAX - 32768u) / 6u) {
    logf_("BLK", "produce_block length overflow");
    return;
  }
  logf_("BLK", "produce_block frame len=%u heap=%u largest=%u", (unsigned)len,
        (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  dumpFrameKeys("BLK", payload, len);
  dumpFrameShape("BLK", payload, len);

  // local patch (memory): the old code took three contiguous blocks sized from the frame
  // (arena len*6+32 KiB, hash buffer len*2, output len) which a 20 KB block already could not get.
  // Now: the output buffer first (heap least fragmented), the parse arena in 4 KB chunks, and the
  // canonical text streamed straight into SHA-256. Same bytes hashed, same bytes sent.
  Arena arena;
  arena.base = NULL; arena.cap = 0; arena.used = 0;
  arena.grow = true;
  size_t ceiling = len * 6 + 32768;
  arena.budget = ceiling + ceiling / 8;
  struct BlkCleanup {
    Arena* a;
    ~BlkCleanup() { arenaRelease(a); }
  } cleanup = { &arena };
  MjParser q; q.p = payload; q.end = payload + len; q.a = &arena; q.fail = false;
  q.zc = true;   // strings without escapes stay in the receive buffer: the tree is ~40% smaller
  q.lazyMin = 256; q.lazyMax = 16384;   // one maze update at a time instead of the whole block as a tree
  arena.reserve = 16u * 1024u;
  mcxWdtFeed();
  Mj* root = mjParseValue(&q);
  mcxWdtFeed();
  mjSkipWs(&q);
  if (q.fail || !root || root->t != MJ_OBJ || q.p != q.end) {
    logf_("BLK", "JSON parse failed (%s; arena %u bytes, heap %u, largest %u)",
          arena.full ? "out of memory" : "invalid JSON", (unsigned)arena.total,
          (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    return;
  }
  logf_("BLK", "parsed: arena %u bytes, heap %u", (unsigned)arena.total, (unsigned)ESP.getFreeHeap());
  Mj* block = NULL;
  for (uint32_t i = 0; i < root->obj.n; i++)
    if (root->obj.kv[i].kl == 5 && memcmp(root->obj.kv[i].k, "block", 5) == 0)
      block = root->obj.kv[i].v;
  if (!block || block->t != MJ_OBJ) {
    logf_("BLK", "no block field");
    return;
  }

  // 1) inject producer_pub (part of the hashed payload!)
  if (!mjObjAppend(block, &arena, "producer_pub", gPubHex)) {
    logf_("BLK", "inject producer_pub failed");
    return;
  }

  // 2) hash = sha256(canonical(block minus excluded, sorted)), streamed
  McxSha256Ctx hc;
  blkHashStart(&hc);
  char hb[512];
  OutBuf ho; ho.p = hb; ho.cap = sizeof(hb); ho.len = 0; ho.fail = false;
  ho.sink = blkHashSink; ho.sinkCtx = &hc;
  mjEmit(block, &ho, true, true, 0);
  if (!ho.fail && ho.len) blkHashSink(&hc, hb, ho.len);
  uint8_t digest[32];
  blkHashFinish(&hc, digest);
  if (ho.fail) { logf_("BLK", "canonical emit failed"); return; }
  char hashHex[65];
  hexEncode(digest, 32, hashHex);

  // 3) signature over the raw 32-byte hash
  char sig[129];
  mcxWdtFeed();
  if (!mcxSign(digest, 32, sig)) { logf_("BLK", "sign failed"); return; }
  mcxWdtFeed();

  // 4) inject hash + signature, emit full block for transport
  if (!mjObjAppend(block, &arena, "hash", hashHex) ||
      !mjObjAppend(block, &arena, "signature", sig)) {
    logf_("BLK", "inject hash/sig failed");
    return;
  }
  // local patch (memory): the signed block is never built in one buffer. Pass 1 only counts bytes and
  // checks UTF-8 (the frame header needs the length); pass 2 writes the same bytes to the socket.
  char prefix[160];
  int pn = snprintf(prefix, sizeof(prefix),
      "{\"type\":\"block_signed\",\"miner_id\":\"%s\",\"block\":", gMinerId);
  BlkCount bc;
  if (pn <= 0 || (size_t)pn >= sizeof(prefix) ||
      !blkEmitSigned(block, prefix, (size_t)pn, hb, sizeof(hb), blkCountSink, &bc)) {
    logf_("BLK", "emit failed");
    return;
  }
  if (!utf8StreamOk(&bc.u)) { logf_("BLK", "refusing malformed UTF-8 in signed block"); return; }
  if (bc.n == 0 || bc.n > MCX_MAX_JSON_BYTES) {
    logf_("BLK", "signed block size %u not allowed", (unsigned)bc.n);
    return;
  }
  if (!gWsUp || !webSocket.beginTextFrame(bc.n)) {
    logf_("BLK", "signed block not queued; transport down");
    return;
  }
  BlkSend bs;
  bs.startMs = millis();
  bool emitted = blkEmitSigned(block, prefix, (size_t)pn, hb, sizeof(hb), blkWsSink, &bs);
  if (!emitted || !bs.ok || webSocket.txLeft() != 0) {
    logf_("BLK", "signed block stream failed (left %u); dropping the connection", (unsigned)webSocket.txLeft());
    webSocket.disconnect();
    return;
  }
  logf_("BLK", "signed block sent hash=%.16s... (%u bytes, heap %u, min free stack %u)", hashHex, (unsigned)bc.n,
        (unsigned)ESP.getFreeHeap(), (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

// local patch: prove at boot that the streamed hash equals the one-shot hash of the same canonical text
static void blockHashSelfTest() {
  static const char sample[] =
      "{\"b\":[1,2.5,{\"z\":\"\\u00e9\\n\",\"a\":true}],\"a\":\"x\\\"y\",\"hash\":\"zzz\",\"c\":null,\"signature\":\"s\"}";
  Arena arena;
  arena.base = NULL; arena.cap = 0; arena.used = 0; arena.grow = true; arena.budget = 16384;
  MjParser q; q.p = sample; q.end = sample + sizeof(sample) - 1; q.a = &arena; q.fail = false;
  Mj* root = mjParseValue(&q);
  bool ok = !q.fail && root && root->t == MJ_OBJ;
  uint8_t d1[32], d2[32];
  char buf[256];
  size_t blen = 0;
  if (ok) {
    OutBuf o; o.p = buf; o.cap = sizeof(buf) - 1; o.len = 0; o.fail = false;
    mjEmit(root, &o, true, true, 0);
    ok = !o.fail;
    if (ok) { mcxSha256((const uint8_t*)buf, o.len, d1); blen = o.len; buf[blen] = 0; }
  }
  if (ok) {
    McxSha256Ctx hc;
    blkHashStart(&hc);
    char tiny[7];
    OutBuf s; s.p = tiny; s.cap = sizeof(tiny); s.len = 0; s.fail = false;
    s.sink = blkHashSink; s.sinkCtx = &hc;
    mjEmit(root, &s, true, true, 0);
    if (!s.fail && s.len) blkHashSink(&hc, tiny, s.len);
    blkHashFinish(&hc, d2);
    ok = !s.fail && memcmp(d1, d2, 32) == 0;
  }
  arenaRelease(&arena);
  logf_("BLK", "hash self-test %s canonical=%s", ok ? "OK" : "FAILED", blen ? buf : "?");
}

// ======= MESSAGE HANDLING =======
// MCX81's sparse_to_dense() currently serializes maze cells as JSON booleans
// (false=open, true=wall). Older/node variants may serialize these as integer
// 0/1. Accept both wire representations, but reject strings, floats, null,
// and numeric values outside the binary cell domain.
static bool readMazeCellBit(JsonVariantConst cell, uint8_t* outBit) {
  if (!outBit) return false;
  if (cell.is<bool>()) {
    *outBit = cell.as<bool>() ? 1u : 0u;
    return true;
  }
  if (cell.is<int>()) {
    const int value = cell.as<int>();
    if (value == 0 || value == 1) {
      *outBit = (uint8_t)value;
      return true;
    }
  }
  return false;
}

// Ghost: the node sends "ghost":[x,y,z] (or null) on maze_init,
// maze_move_ack, wall_hit and wall_hit_solved, and state["ghost"] on
// maze_state (node.py: _ghost_tuple). Mirror the PC miner: only trust it
// when the maze is bigger than 5 (no ghost exists at size <= 5).
static bool readGhostCoord(JsonVariantConst v, int size, int8_t out[3]) {
  if (size <= 5 || size > MAX_MAZE_DIM) return false;
  JsonArrayConst a = v.as<JsonArrayConst>();
  if (a.isNull() || a.size() < 3) return false;
  int tmp[3];
  for (int i = 0; i < 3; ++i) {
    JsonVariantConst c = a[i];
    if (!c.is<int>()) return false;
    tmp[i] = c.as<int>();
    if (tmp[i] < 0 || tmp[i] >= size) return false;
  }
  for (int i = 0; i < 3; ++i) out[i] = (int8_t)tmp[i];
  return true;
}

static void setGhostFrom(JsonVariantConst v, int size) {
  int8_t g[3];
  if (readGhostCoord(v, size, g)) {
    memcpy(gGhost, g, sizeof(gGhost));
    gHasGhost = true;
  } else {
    gHasGhost = false;
  }
}

static bool adoptMazeArr(JsonVariantConst arr, int size) {
  // Validate before multiplying; a malformed peer-supplied size must not cause
  // signed overflow in size*size*size before the bounds check.
  if (size <= 0 || size > MAX_MAZE_DIM) {
    // Oversize (never undersize: node floor is 5): the chain outgrew this
    // firmware's RAM budget. Wait loudly instead of reconnect-spinning —
    // ghost shrink may bring it back into range, else raise MAX_MAZE_DIM
    // (needs PSRAM-class RAM: ~10 bytes/cell) and reflash.
    gMazeTooBig = (size > MAX_MAZE_DIM);
    logf_("MAZE", "bad size %d (max %d)", size, MAX_MAZE_DIM);
    return false;
  }
  if (gStreamValid) {
    // Streaming path (handleMessage): the maze array was already parsed
    // straight into gStreamCells; the redacted document's "maze" is [].
    if (gStreamDim != size) {
      logf_("MAZE", "streamed maze dim=%d != size field %d", gStreamDim, size);
      clearStreamedMaze();
      return false;
    }
    const int streamCells = gStreamDim * gStreamDim * gStreamDim;
    if (!ensureMazeCap(streamCells) || !ensureBfsCap(streamCells)) {
      mazeAllocFailed(streamCells);
      clearStreamedMaze();
      return false;
    }
    gMazeAllocFails = 0;
    gMazeTooBig = false;
    gDim = gStreamDim;
    memcpy(gCells, gStreamCells, (size_t)streamCells);
    clearStreamedMaze();
    return true;
  }
  const int cells = size * size * size; // size is now bounded by MAX_MAZE_DIM
  if (arr.isNull()) {
    logf_("MAZE", "maze payload is not an array");
    return false;
  }
  // Preflight the complete cube before mutating the active local maze.
  for (int z = 0; z < size; z++) {
    JsonArrayConst zl = arr[z].as<JsonArrayConst>();
    if (zl.isNull() || zl.size() != (size_t)size) {
      logf_("MAZE", "invalid maze layer %d", z);
      return false;
    }
    for (int y = 0; y < size; y++) {
      JsonArrayConst yl = zl[y].as<JsonArrayConst>();
      if (yl.isNull() || yl.size() != (size_t)size) {
        logf_("MAZE", "invalid maze row z=%d y=%d", z, y);
        return false;
      }
      for (int x = 0; x < size; x++) {
        JsonVariantConst cell = yl[x];
        uint8_t bit = 0;
        if (!readMazeCellBit(cell, &bit)) {
          logf_("MAZE", "invalid maze cell type/value at (%d,%d,%d); expected bool or integer 0/1",
                x, y, z);
          return false;
        }
      }
    }
  }
  gMazeTooBig = false;
  if (!ensureMazeCap(cells) || !ensureBfsCap(cells)) {
    mazeAllocFailed(cells);
    return false;
  }
  gMazeAllocFails = 0;
  gDim = size;
  for (int z = 0; z < size; z++) {
    JsonArrayConst zl = arr[z].as<JsonArrayConst>();
    for (int y = 0; y < size; y++) {
      JsonArrayConst yl = zl[y].as<JsonArrayConst>();
      for (int x = 0; x < size; x++) {
        uint8_t bit = 0; // preflight validated each cell above
        if (!readMazeCellBit(yl[x], &bit)) return false; // defensive against document mutation
        gCells[cellIdx(x, y, z)] = bit;
      }
    }
  }
  return true;
}

// Self-draw: generate maze locally from seed, verify root, adopt on match.
// Returns false (caller falls back to node-sent maze) on any failure.
static bool trySelfDrawMaze(int size, const char* seedHex, int densityPpm,
                            const char* mazeRoot, const char* where) {
  if (!seedHex || !*seedHex || !mazeRoot || strlen(mazeRoot) != 64) return false;
  if (size < 5 || size > MAX_MAZE_DIM) return false;
  sendMinerDrawing(true, size);
  uint32_t t0 = millis();
  mcxWdtFeed();
  uint8_t* cells = mcxGenerateMazeLocal(seedHex, size, densityPpm);
  mcxWdtFeed();
  sendMinerDrawing(false, size);
  if (!cells) {
    gLocalGenFail++;
    logf_("LOCAL-GEN", "%s size=%d generation failed/OOM, using node maze", where, size);
    return false;
  }
  int ncells = size * size * size;
  uint8_t root[32];
  keccak256(cells, (size_t)ncells, root);
  char rootHex[65];
  hexEncode(root, 32, rootHex);
  bool match = true;
  for (int i = 0; i < 64; i++) {
    char a = rootHex[i], b = mazeRoot[i];
    if (b >= 'A' && b <= 'F') b = (char)(b - 'A' + 'a');
    if (a != b) { match = false; break; }
  }
  if (!match) {
    gLocalGenMismatch++;
    logf_("LOCAL-GEN", "%s size=%d root MISMATCH local=%.12s node=%.12s, using node maze",
          where, size, rootHex, mazeRoot);
    free(cells);
    return false;
  }
  if (!ensureMazeCap(ncells) || !ensureBfsCap(ncells)) {
    gLocalGenFail++;
    free(cells);
    logf_("LOCAL-GEN", "%s size=%d alloc failed, using node maze", where, size);
    return false;
  }
  gMazeTooBig = false;
  gDim = size;
  memcpy(gCells, cells, (size_t)ncells);
  free(cells);
  clearStreamedMaze();
  gLocalGenOk++;
  logf_("LOCAL-GEN", "%s size=%d root MATCH %.12s took %lums, using LOCAL maze (ok=%lu mismatch=%lu fail=%lu)",
        where, size, rootHex, (unsigned long)(millis() - t0),
        (unsigned long)gLocalGenOk, (unsigned long)gLocalGenMismatch,
        (unsigned long)gLocalGenFail);
  return true;
}

// Read a coordinate triple without narrowing or wrapping malformed JSON values
// into int8_t. Maze dimensions are <= MAX_MAZE_DIM, so accepted values fit.
static bool readMazeCoord(JsonArrayConst a, int size, int8_t out[3]) {
  if (a.isNull() || a.size() < 3 || size <= 0 || size > MAX_MAZE_DIM) return false;
  int tmp[3];
  for (int i = 0; i < 3; ++i) {
    JsonVariantConst v = a[i];
    if (!v.is<int>()) return false;
    tmp[i] = v.as<int>();
    if (tmp[i] < 0 || tmp[i] >= size) return false;
  }
  for (int i = 0; i < 3; ++i) out[i] = (int8_t)tmp[i];
  return true;
}

// Stable wait state for an oversized chain maze; reconnecting cannot fix the cap.
static void waitForSupportedMaze(const char* source) {
  gHasMaze = false;
  gHasGhost = false;
  gAwait = AWAIT_NONE;
  gPhase = PH_WAIT_MAZE;
  gMazeTooBig = true;
  gConnectedMs = millis();
  logf_("MAZE", "%s exceeds firmware MAX_MAZE_DIM=%d; staying registered",
        source ? source : "maze", MAX_MAZE_DIM);
}

// Apply a server wall delta to the local maze copy: sealed cells become
// walls (1), opened cells become open (0). The node seals cells behind
// the miner and opens others as it moves (maze_move_ack top-level
// "sealed_walls" = full current set, state "sealed_walls"/"opened_walls"
// = per-move deltas). Without these the local BFS view diverges from
// the authoritative layout: it routes through sealed cells (wall-hit
// penalties) or reports "no path" through opened ones.
static void applyWallList(JsonVariantConst arr, uint8_t val, const char* what) {
  if (arr.isNull() || gDim <= 0 || !gCells) return;
  JsonArrayConst a = arr.as<JsonArrayConst>();
  if (a.isNull()) return;
  int n = 0;
  for (size_t i = 0; i < a.size(); i++) {
    JsonArrayConst w = a[i].as<JsonArrayConst>();
    if (w.isNull() || w.size() < 3) continue;
    if (!w[0].is<int>() || !w[1].is<int>() || !w[2].is<int>()) continue;
    int x = w[0].as<int>(), y = w[1].as<int>(), z = w[2].as<int>();
    if (!inBounds(x, y, z)) continue;
    int ci = cellIdx(x, y, z);
    if (val == 1) {
      gCells[ci] = 1;
      if (gSealed) gSealed[ci] = 1;
    } else {
      // "opened": the node only ever reports base walls here — its move
      // validation maze never opens them (it only discards them from the
      // sealed set, which they were never in). Opening gCells would plan
      // routes through a wall the node rejects with wall_hit. So only
      // clear the sealed mark; open the cell itself only if it was
      // genuinely sealed (defensive: a truly un-sealed cell is open in
      // the base maze).
      if (gSealed && gSealed[ci]) { gSealed[ci] = 0; gCells[ci] = 0; }
    }
    n++;
  }
  if (n) logf_("MAZE", "%s %d cells", what, n);
}

// Replace the tracked sealed set with the node's authoritative full set
// (move-ack / wall_hit_solved top-level sealed_walls). The maze array
// already carries these as walls; only the separate bitset is rebuilt.
static void applySealedSetFull(JsonVariantConst arr) {
  clearSealedSet();
  applyWallList(arr, 1, "sealed");
}

static void resetRoundState(bool newMaze) {
  gHasPrev = false;
  gPrevA = -1;
  gNoPathCount = 0;
  gEps = AI_EPS_START;
  if (newMaze) gLlmNeedScore = true;
}

// local patch (diagnostic): print what the node really sent in start/goal when we reject it.
static void diagDumpVal(const char* name, JsonVariantConst v) {
  char buf[96];
  OutBuf o = { buf, sizeof(buf) - 1, 0, false };
  mjEmit((Mj*)v.rawMj(), &o, false, false, 0);
  buf[o.len < sizeof(buf) - 1 ? o.len : sizeof(buf) - 1] = 0;
  logf_("DIAG", "%s = %s%s", name, o.len ? buf : "(missing)", o.fail ? " (truncated)" : "");
}

static void handleMazeInit(JsonDocument& doc) {
  int size = doc["size"] | 0;
  JsonVariantConst arr = doc["maze"];
  bool selfDrawn = trySelfDrawMaze(size, doc["seed_hex"] | (const char*)"",
      doc["density_ppm"] | 500000, doc["maze_root"] | (const char*)"", "maze_init");
  if (!selfDrawn && arr.isNull() && !gStreamValid) { logf_("MAZE", "maze_init missing maze"); doReconnect("maze_init missing maze"); return; }
  if (!selfDrawn && !adoptMazeArr(arr, size)) {
    if (gMazeTooBig) waitForSupportedMaze("maze_init");
    else doReconnect("bad maze_init");
    return;
  }
  int8_t nextCur[3], nextGoal[3];
  if (!readMazeCoord(doc["start"].as<JsonArrayConst>(), size, nextCur) ||
      !readMazeCoord(doc["goal"].as<JsonArrayConst>(), size, nextGoal)) {
    diagDumpVal("maze_init.size", doc["size"]); diagDumpVal("maze_init.start", doc["start"]); diagDumpVal("maze_init.goal", doc["goal"]);   // local patch (diagnostic)
    logf_("MAZE", "maze_init has invalid start/goal coordinates");
    doReconnect("invalid maze_init coordinates");
    return;
  }
  // The node also bakes sealed walls into the maze array; applying the
  // list again is idempotent belt-and-braces.
  clearSealedSet();  // new maze: whatever was sealed is gone
  applyWallList(doc["sealed_walls"].as<JsonVariantConst>(), 1, "sealed");
  setGhostFrom(doc["ghost"], size);
  memcpy(gCur, nextCur, sizeof(gCur));
  memcpy(gGoal, nextGoal, sizeof(gGoal));
  gNonce = doc["movenonce"] | (int64_t)0;
  gGrowth = doc["growthcount"] | (int64_t)0;
  gHasMaze = true;
  gPhase = PH_MINE;
  gAwait = AWAIT_NONE;
  gWallHeat = 0;
  resetRoundState(true);
  gNextMoveMs = millis();
  logf_("MAZE", "maze_init dim=%d start=(%d,%d,%d) goal=(%d,%d,%d) nonce=%lld growth=%lld",
        gDim, gCur[0], gCur[1], gCur[2], gGoal[0], gGoal[1], gGoal[2],
        (long long)gNonce, (long long)gGrowth);
}

static void handleMazeState(JsonDocument& doc) {
  JsonObjectConst st = doc["state"].as<JsonObjectConst>();
  if (st.isNull()) { logf_("SYNC", "maze_state without state"); gAwait = AWAIT_NONE; return; }
  JsonVariantConst arr = st["maze"];
  int size = st["size"] | 0;
  bool selfDrawn = trySelfDrawMaze(size, st["seed_hex"] | (const char*)"",
      st["walldensityppm"] | 500000, st["mazeroot"] | (const char*)"", "maze_state");
  if (!selfDrawn && (arr.isNull() && !gStreamValid || !adoptMazeArr(arr, size))) {
    gAwait = AWAIT_NONE;
    if (gMazeTooBig) waitForSupportedMaze("maze_state");
    else doReconnect("bad maze_state");
    return;
  }
  int8_t nextCur[3], nextGoal[3];
  if (!readMazeCoord(st["position"].as<JsonArrayConst>(), size, nextCur) ||
      !readMazeCoord(st["goal"].as<JsonArrayConst>(), size, nextGoal)) {
    logf_("SYNC", "maze_state has invalid position/goal coordinates");
    gAwait = AWAIT_NONE;
    doReconnect("invalid maze_state coordinates");
    return;
  }
  memcpy(gCur, nextCur, sizeof(gCur));
  memcpy(gGoal, nextGoal, sizeof(gGoal));
  setGhostFrom(st["ghost"], size);
  gNonce = st["movenonce"] | (int64_t)0;
  gGrowth = st["growthcount"] | (int64_t)0;
  gHasMaze = true;
  gPhase = PH_MINE;
  gAwait = AWAIT_NONE;
  gAwaitFails = 0;
  // Do NOT reset gNoPathCount here: this maze_state is the SAME maze the
  // resync asked about, so a no-path verdict survives the round trip
  // (resetting it let the "no path (limit)" escape never fire). And do
  // not clobber a pending no-path backoff in gNextMoveMs: resuming
  // immediately after every resync is what spun the 2-7 ms loop.
  gHasPrev = false;
  if ((int32_t)(gNextMoveMs - millis()) < 0) gNextMoveMs = millis();
  logf_("SYNC", "resynced pos=(%d,%d,%d) goal=(%d,%d,%d) nonce=%lld growth=%lld",
        gCur[0], gCur[1], gCur[2], gGoal[0], gGoal[1], gGoal[2],
        (long long)gNonce, (long long)gGrowth);
}

static void handleMoveAck(JsonDocument& doc) {
  // The node echoes authoritative counters on both success and rejection.
  if (!doc["movenonce"].isNull()) gNonce = doc["movenonce"].as<int64_t>();
  if (!doc["growthcount"].isNull()) gGrowth = doc["growthcount"].as<int64_t>();
  setGhostFrom(doc["ghost"], gDim);
  gAwait = AWAIT_NONE;
  gAwaitFails = 0;

  const bool success = doc["success"] | false;
  const char* msg = doc["message"] | "";
  JsonObjectConst st = doc["state"].as<JsonObjectConst>();

  if (success) {
    stepLedToggle();
    const bool caught = !st.isNull() && (st["caught"] | false);
    const bool goalMoved = !st.isNull() && (st["goal_moved"] | false);
    const bool goalCaught = caught && !st["newsize"].isNull();
    const bool hasNewMaze = !doc["maze"].isNull() || gStreamValid || !doc["seed_hex"].isNull();

    if (hasNewMaze) {
      // Goal catches and ghost catches both replace the maze. Adopt the NEW
      // maze before validating its coordinates or computing features; the
      // state.position in a caught ack may describe the old maze and must not
      // be validated against the new maze dimensions.
      const int size = doc["size"] | 0;
      bool selfDrawn = trySelfDrawMaze(size, doc["seed_hex"] | (const char*)"",
          doc["density_ppm"] | 500000, doc["maze_root"] | (const char*)"", "catch");
      if (!selfDrawn && !adoptMazeArr(doc["maze"].as<JsonVariantConst>(), size)) {
        if (gMazeTooBig) waitForSupportedMaze("maze_move_ack");
        else doReconnect("bad maze in move ack");
        return;
      }

      int8_t nextCur[3], nextGoal[3];
      if (!readMazeCoord(doc["start"].as<JsonArrayConst>(), size, nextCur) ||
          !readMazeCoord(doc["goal"].as<JsonArrayConst>(), size, nextGoal)) {
        logf_("MAZE", "new maze ack has invalid start/goal coordinates");
        doReconnect("invalid new maze ack coordinates");
        return;
      }
      memcpy(gCur, nextCur, sizeof(gCur));
      memcpy(gGoal, nextGoal, sizeof(gGoal));
      if (!doc["movenonce"].isNull()) gNonce = doc["movenonce"].as<int64_t>();
      if (!doc["growthcount"].isNull()) gGrowth = doc["growthcount"].as<int64_t>();
      clearSealedSet();  // new maze: whatever was sealed is gone
      applyWallList(doc["sealed_walls"].as<JsonVariantConst>(), 1, "sealed");
      setGhostFrom(doc["ghost"], size);  // re-read against the NEW maze dim

      // Learn from the previous maze using a terminal transition: never
      // bootstrap Q-values from the newly spawned maze. A goal capture is
      // distinct from a ghost capture (only goal capture includes state.newsize).
      int open[6];
      computeOpen(open);
      const float reward = goalCaught ? AI_R_GOAL : (caught ? AI_R_GHOST : 0.0f);
      aiLearn(reward, true, open);
      gWallHeat *= 0.9f;
      resetRoundState(true);
      gHasMaze = true;
      gPhase = PH_MINE;
      gNoPathCount = 0;
      gNextMoveMs = millis() + MOVE_PACING_MS;
      logf_("MAZE", "%s -> new maze dim=%d growth=%lld",
            goalCaught ? "goal caught" : (caught ? "ghost caught / maze shrunk" : "maze changed"),
            gDim, (long long)gGrowth);
      return;
    }

    // No maze replacement: all supplied coordinates belong to the active
    // maze. Validate before narrowing JSON integers to int8_t.
    if (!st.isNull() && !st["position"].isNull()) {
      int8_t nextCur[3];
      if (!readMazeCoord(st["position"].as<JsonArrayConst>(), gDim, nextCur)) {
        logf_("MOVE", "ack has invalid position coordinates");
        doReconnect("invalid move ack position");
        return;
      }
      memcpy(gCur, nextCur, sizeof(gCur));
    }
    if (!st.isNull() && !st["goal"].isNull()) {
      int8_t nextGoal[3];
      if (!readMazeCoord(st["goal"].as<JsonArrayConst>(), gDim, nextGoal)) {
        logf_("MOVE", "ack has invalid goal coordinates");
        doReconnect("invalid move ack goal");
        return;
      }
      memcpy(gGoal, nextGoal, sizeof(gGoal));
    }

    // The top-level list is the authoritative sealed-wall set for this maze;
    // state-level lists are per-move deltas. Apply them before computing the
    // next-state features used by the learner.
    applySealedSetFull(doc["sealed_walls"].as<JsonVariantConst>());
    if (!st.isNull()) {
      applyWallList(st["sealed_walls"].as<JsonVariantConst>(), 1, "sealed");
      applyWallList(st["opened_walls"].as<JsonVariantConst>(), 0, "opened");
    }

    int open[6];
    computeOpen(open);
    float reward = 0.0f;
    bool terminal = false;
    if (caught) {
      // Defensive fallback: normal server replies for a ghost catch include a
      // replacement maze. If that payload is missing, do not bootstrap across
      // the reset; request full state below.
      reward = AI_R_GHOST;
      terminal = true;
    } else if (goalMoved) {
      reward = 0.0f;
    } else {
      const int d = manhattan(gCur, gGoal);
      reward = (gPrevDist > d) ? AI_R_REWARD_STEP :
               ((gPrevDist < d) ? -AI_R_REWARD_STEP : 0.0f);
    }
    aiLearn(reward, terminal, open);
    gWallHeat *= 0.9f;
    if (caught) requestResync("caught ack without replacement maze");
    gNextMoveMs = millis() + MOVE_PACING_MS;
  } else {
    const int ackSize = !st.isNull() && !st["size"].isNull() ? (st["size"] | 0) : (doc["size"] | 0);
    if (ackSize > 0 && gDim > 0 && ackSize != gDim) {
      gHasPrev = false;
      logf_("MOVE", "rejected: maze size changed %d -> %d; syncing", gDim, ackSize);
      requestResync("rejected move size mismatch");
      gNextMoveMs = millis() + 1000;
      return;
    }
    // Rejections without a position leave the local maze state untrusted.
    // Fetch authoritative state instead of repeating a move from stale coords.
    if (st.isNull() || st["position"].isNull()) {
      gHasPrev = false;
      logf_("MOVE", "rejected: %s; syncing authoritative maze state",
            msg[0] ? msg : "unknown reason");
      requestResync("rejected move has no authoritative position");
      gNextMoveMs = millis() + 1000;
      return;
    }

    if (!st["position"].isNull()) {
      int8_t nextCur[3];
      if (!readMazeCoord(st["position"].as<JsonArrayConst>(), gDim, nextCur)) {
        logf_("MOVE", "rejection has invalid position coordinates");
        doReconnect("invalid rejected move position");
        return;
      }
      memcpy(gCur, nextCur, sizeof(gCur));
    }
    if (!st.isNull() && !st["goal"].isNull()) {
      int8_t nextGoal[3];
      if (!readMazeCoord(st["goal"].as<JsonArrayConst>(), gDim, nextGoal)) {
        logf_("MOVE", "rejection has invalid goal coordinates");
        doReconnect("invalid rejected move goal");
        return;
      }
      memcpy(gGoal, nextGoal, sizeof(gGoal));
    }

    if (strncmp(msg, "Nonce mismatch", 14) == 0) {
      const char* pExpected = strstr(msg, "expected");
      if (pExpected) {
        const long long expected = atoll(pExpected + 8);
        if (expected > 0) gNonce = expected - 1;
      }
      logf_("MOVE", "nonce resync -> %lld", (long long)gNonce);
      applySealedSetFull(doc["sealed_walls"].as<JsonVariantConst>());
      int open[6];
      computeOpen(open);
      aiLearn(AI_R_REJECT, false, open);
      gNextMoveMs = millis();
    } else {
      applySealedSetFull(doc["sealed_walls"].as<JsonVariantConst>());
      int open[6];
      computeOpen(open);
      aiLearn(AI_R_REJECT, false, open);
      gWallHeat = 1.0f;
      logf_("MOVE", "rejected: %s", msg);
      gNextMoveMs = millis() + MOVE_PACING_MS;
    }
  }
}

static void handleWallHit(JsonDocument& doc) {
  // reply to our move: a wall PoW challenge is pending server-side.
  gAwait = AWAIT_NONE;
  gAwaitFails = 0;
  // Do NOT adopt movenonce here: the wall-hit reply carries the ATTEMPTED
  // nonce (node.py R27 comment), not the un-incremented row nonce, so
  // adopting it puts this miner one ahead (the PC miner explicitly skips
  // it for the same reason). gNonce stays at the last accepted move nonce;
  // the authoritative nonce arrives with wall_hit_solved / the next state.
  if (!doc["growthcount"].isNull()) gGrowth = doc["growthcount"].as<int64_t>();
  setGhostFrom(doc["ghost"], doc["size"] | gDim);

  const char* seed = doc["seed"] | (const char*)"";
  int diff = doc["difficulty"] | 5;
  if (!*seed) { requestResync("wall_hit without seed"); return; }
  if (strlen(seed) >= sizeof(gPowSeed)) {
    logf_("POW", "challenge seed too long (%u bytes)", (unsigned)strlen(seed));
    doReconnect("oversized PoW seed");
    return;
  }
  // Repeat of the challenge we're already solving (e.g. stale in-flight
  // move answered while _pending_pow was set): keep our nonce progress.
  if (gPowPending && strcmp(gPowSeed, seed) == 0) {
    if (diff == gPowDiff) { gAwaitFails = 0; return; }
    if (diff < 1) diff = 1;
    if (diff > 64) diff = 64;
    gPowDiff = diff;   // same seed, retargeted difficulty: keep progress
    gAwaitFails = 0;
    return;
  }
  strncpy(gPowSeed, seed, sizeof(gPowSeed) - 1);
  gPowSeed[sizeof(gPowSeed) - 1] = 0;
  gPowDiff = diff;
  if (gPowDiff < 1) gPowDiff = 1;
  if (gPowDiff > 64) gPowDiff = 64;
  gPowPending = true;
  gPowSolved = false;
  gPowNonce = 0;
  gPowStartMs = millis();

  int open[6];
  computeOpen(open);
  aiLearn(AI_R_WALL, false, open);
  gWallHeat = 1.0f;
  logf_("POW", "wall hit, difficulty=%d", gPowDiff);
}

static void handleWallSolved(JsonDocument& doc) {
  gAwait = AWAIT_NONE;
  gAwaitFails = 0;
  bool accepted = doc["accepted"] | false;
  if (!doc["movenonce"].isNull()) gNonce = doc["movenonce"].as<int64_t>();
  if (!doc["growthcount"].isNull()) gGrowth = doc["growthcount"].as<int64_t>();
  if (!accepted) {
    logf_("POW", "solve REJECTED");
    requestResync("pow rejected");
    return;
  }
  stepLedToggle();
  bool caught = doc["caught"] | false;
  logf_("POW", "solved OK%s", caught ? " (ghost caught us)" : "");
  // The accepted reply already carries the authoritative post-solve
  // state (position/goal/size/maze, sealed walls baked in) — adopt it
  // directly and skip a full get_maze_state round trip. Fall back to
  // resync if the reply is incomplete.
  JsonVariantConst arr = doc["maze"].as<JsonVariantConst>();
  JsonArrayConst pos = doc["position"].as<JsonArrayConst>();
  JsonArrayConst go = doc["goal"].as<JsonArrayConst>();
  int size = doc["size"] | 0;
  if (!arr.isNull() && adoptMazeArr(arr, size)) {
    applySealedSetFull(doc["sealed_walls"].as<JsonVariantConst>());
    int8_t nextCur[3], nextGoal[3];
    if (!readMazeCoord(pos, size, nextCur) || !readMazeCoord(go, size, nextGoal)) {
      logf_("POW", "wall_hit_solved has invalid position/goal coordinates");
      doReconnect("invalid wall solve coordinates");
      return;
    }
    memcpy(gCur, nextCur, sizeof(gCur));
    memcpy(gGoal, nextGoal, sizeof(gGoal));
    setGhostFrom(doc["ghost"], size);
    gHasMaze = true;
    if (gPhase != PH_MINE) gPhase = PH_MINE;
    gHasPrev = false;
    gNoPathCount = 0;
    if (caught) resetRoundState(true);
    logf_("SYNC", "adopted post-solve pos=(%d,%d,%d) goal=(%d,%d,%d)",
          gCur[0], gCur[1], gCur[2], gGoal[0], gGoal[1], gGoal[2]);
    gNextMoveMs = millis() + MOVE_PACING_MS;
  } else if (gMazeTooBig) {
    waitForSupportedMaze("wall_hit_solved");
  } else {
    requestResync("after wall solve");
  }
}

// ======= STREAMING MAZE PARSER (fix 1) =======
// Why: JsonDocument::_parse() mallocs len*24+32768 for the generic arena.
// A maze is dim^3 JSON booleans, so a dim-16 maze_init is ~25 KiB of JSON
// but needs a ~638 KiB arena — more than the ESP32's whole SRAM — and the
// miner then drops the maze and never mines again once the maze grows past
// ~dim 8-10. The maze is the only huge field in these messages, so parse
// just that array with a dedicated streaming parser that writes 1 byte per
// cell straight into a malloc'd buffer (dim 16 = 4 KiB, dim 24 = 13.5 KiB),
// then parse the REST of the message (with the maze array redacted to [])
// through the normal generic parser. Maze data, algorithm and signing are
// untouched; only the parsing path changes.
struct MazeStream {
  const char* p;
  const char* end;
  uint8_t* buf;
  size_t len;
  size_t cap;
  bool fail;
  bool tooBig;
  int layerCounts[24];
  int nLayers;
  int rowCounts[24 * 24];
  int nRows;
};

static void msSkipWs(MazeStream* m) {
  while (m->p < m->end && (*m->p == ' ' || *m->p == '\t' || *m->p == '\n' || *m->p == '\r')) m->p++;
}

static bool msAppendCell(MazeStream* m, uint8_t cellBit) {
  if (m->len >= (size_t)MAX_MAZE_DIM * MAX_MAZE_DIM * MAX_MAZE_DIM) {
    m->tooBig = true;
    m->fail = true;
    return false;
  }
  if (m->len == m->cap) {
    size_t ncap = m->cap ? m->cap * 2 : 1024;
    uint8_t* nb = (uint8_t*)realloc(m->buf, ncap);
    if (!nb) { m->fail = true; return false; }
    m->buf = nb;
    m->cap = ncap;
  }
  m->buf[m->len++] = cellBit;
  return true;
}

static int msParseArray(MazeStream* m, int depth);

static int msParseArray(MazeStream* m, int depth) {
  msSkipWs(m);
  if (m->fail || m->p >= m->end || *m->p != '[') { m->fail = true; return 0; }
  m->p++;
  msSkipWs(m);
  if (m->p < m->end && *m->p == ']') { m->p++; return 0; }
  int count = 0;
  for (;;) {
    if (depth >= 3) {
      // Leaf cell: JSON boolean (node) or integer 0/1 (older variants).
      // Anything else (string/float/null/other int) is rejected, same as
      // readMazeCellBit() in the generic path.
      // local patch: skip whitespace before the cell. The node sends "[false, true, ...]" with a
      // space after each comma; without this the parser refused every maze not written compactly,
      // so each goal-catch ack fell back to the generic parser and ran out of memory from dim ~15.
      msSkipWs(m);
      uint8_t cellBit = 0;
      if ((size_t)(m->end - m->p) >= 4 && memcmp(m->p, "true", 4) == 0) {
        cellBit = 1;
        m->p += 4;
      } else if ((size_t)(m->end - m->p) >= 5 && memcmp(m->p, "false", 5) == 0) {
        cellBit = 0;
        m->p += 5;
      } else if (m->p < m->end && (*m->p == '0' || *m->p == '1')) {
        cellBit = (uint8_t)(*m->p - '0');
        m->p++;
      } else {
        m->fail = true;
        return 0;
      }
      if (!msAppendCell(m, cellBit)) return 0;
    } else {
      int child = msParseArray(m, depth + 1);
      if (m->fail) return 0;
      if (depth == 1) {
        if (m->nLayers >= MAX_MAZE_DIM) { m->tooBig = true; m->fail = true; return 0; }
        m->layerCounts[m->nLayers++] = child;
      } else if (depth == 2) {
        if (m->nRows >= MAX_MAZE_DIM * MAX_MAZE_DIM) { m->tooBig = true; m->fail = true; return 0; }
        m->rowCounts[m->nRows++] = child;
      }
    }
    count++;
    if (count > MAX_MAZE_DIM) { m->tooBig = true; m->fail = true; return 0; }
    msSkipWs(m);
    if (m->p < m->end && *m->p == ',') { m->p++; continue; }
    if (m->p < m->end && *m->p == ']') { m->p++; break; }
    m->fail = true;
    return 0;
  }
  return count;
}

// Parse the maze array span [s, s+n) into a fresh malloc'd cell buffer.
// Returns true on success (*outCells owned by the caller, *outDim = cube
// dim). On structural overflow past MAX_MAZE_DIM sets *outTooBig (the
// caller still redacts + parses the rest so the size field reaches the
// oversize wait path in the handlers).
static bool streamParseMaze(const char* s, size_t n, uint8_t** outCells,
                            int* outDim, bool* outTooBig) {
  if (!s || n == 0 || !outCells || !outDim || !outTooBig) return false;
  *outCells = NULL;
  *outDim = 0;
  *outTooBig = false;
  MazeStream m;
  memset(&m, 0, sizeof(m));
  m.p = s;
  m.end = s + n;
  int dim = msParseArray(&m, 1);
  msSkipWs(&m);
  if (m.fail || m.p != m.end || dim <= 0 || dim > MAX_MAZE_DIM) {
    if (m.buf) free(m.buf);
    *outTooBig = m.tooBig;
    return false;
  }
  // Cubic shape: every layer has dim rows, every row has dim cells.
  if (m.nLayers != dim || m.nRows != dim * dim ||
      m.len != (size_t)dim * dim * dim) {
    free(m.buf);
    return false;
  }
  for (int i = 0; i < m.nLayers; i++)
    if (m.layerCounts[i] != dim) { free(m.buf); return false; }
  for (int i = 0; i < m.nRows; i++)
    if (m.rowCounts[i] != dim) { free(m.buf); return false; }
  *outCells = m.buf;
  *outDim = dim;
  return true;
}

// local patch: cut the maze span [st, en) down to "[]" INSIDE the receive buffer and return the new frame length.
// A move ack at maze size 19 is ~52 KB (6859 cells) and the board's largest free block is ~43 KB, so the old
// malloc(len+1) copy of the whole frame failed on every ack and the miner froze on one cell. Nothing is
// allocated here; the bytes after the new length are left as they were (stale), a NUL is added when it fits.
static size_t mazeRedactInPlace(char* buf, size_t len, size_t st, size_t en) {
  if (!buf || st + 2 > en || en > len) return len;   // nothing to cut / inconsistent span: frame unchanged
  buf[st] = '[';
  buf[st + 1] = ']';
  size_t tail = len - en;
  memmove(buf + st + 2, buf + en, tail);
  size_t nl = st + 2 + tail;
  if (nl < len) buf[nl] = 0;
  return nl;
}

// Sparse wire maze: {"open":[[x,y,z],...],"size":N} (maze_init/maze_state).
// Stream-parse ints: triples of open coords, final int is size. Builds
// all-walls cells then clears open cells. Fallback only; self-draw is
// primary. Returns false on malformed/oversize (caller still redacts).
static bool streamParseSparseMaze(const char* s, size_t n, uint8_t** outCells,
                                  int* outDim, bool* outTooBig) {
  if (!s || n == 0 || !outCells || !outDim || !outTooBig) return false;
  *outCells = NULL; *outDim = 0; *outTooBig = false;
  // First pass: count ints and capture last (size).
  int count = 0; long last = -1;
  for (size_t i = 0; i < n; i++) {
    if ((s[i] >= '0' && s[i] <= '9') ||
        (s[i] == '-' && i + 1 < n && s[i+1] >= '0' && s[i+1] <= '9')) {
      long v = strtol(s + i, NULL, 10);
      last = v; count++;
      if (s[i] == '-') i++;
      while (i < n && s[i] >= '0' && s[i] <= '9') i++;
      i--;
    }
  }
  if (count < 4 || (count - 1) % 3 != 0) return false;
  int dim = (int)last;
  if (dim < 5) return false;
  if (dim > MAX_MAZE_DIM) { *outTooBig = true; return false; }
  int cells = dim * dim * dim;
  uint8_t* buf = (uint8_t*)malloc((size_t)cells);
  if (!buf) return false;
  memset(buf, 1, (size_t)cells);
  int idx = 0; long triple[3];
  for (size_t i = 0; i < n && idx < count - 1; i++) {
    if ((s[i] >= '0' && s[i] <= '9') ||
        (s[i] == '-' && i + 1 < n && s[i+1] >= '0' && s[i+1] <= '9')) {
      triple[idx % 3] = strtol(s + i, NULL, 10);
      idx++;
      if (idx % 3 == 0) {
        long x = triple[0], y = triple[1], z = triple[2];
        if (x < 0 || y < 0 || z < 0 || x >= dim || y >= dim || z >= dim) {
          free(buf); return false;
        }
        buf[(z * dim + y) * dim + x] = 0;
      }
      if (s[i] == '-') i++;
      while (i < n && s[i] >= '0' && s[i] <= '9') i++;
      i--;
    }
  }
  *outCells = buf; *outDim = dim;
  return true;
}

// Find the "maze" key's array/object span in a JSON message. String-aware: only a
// real object key matches, never the word inside a string value. Returns
// true with [start,end) = the array including brackets.
static bool findMazeSpan(const char* payload, size_t len,
                         size_t* outStart, size_t* outEnd) {
  size_t i = 0;
  while (i < len) {
    if (payload[i] != '"') { i++; continue; }
    size_t j = i + 1;
    bool closed = false;
    while (j < len) {
      char c = payload[j];
      if (c == '\\') { j += 2; continue; }
      if (c == '"') { closed = true; break; }
      j++;
    }
    if (!closed) return false;
    size_t klen = j - (i + 1);
    bool isMazeKey = (klen == 4 && memcmp(payload + i + 1, "maze", 4) == 0);
    i = j + 1;
    if (!isMazeKey) continue;
    size_t k = i;
    while (k < len && (payload[k] == ' ' || payload[k] == '\t' ||
                       payload[k] == '\n' || payload[k] == '\r')) k++;
    if (k >= len || payload[k] != ':') continue;
    k++;
    while (k < len && (payload[k] == ' ' || payload[k] == '\t' ||
                       payload[k] == '\n' || payload[k] == '\r')) k++;
    if (k >= len || (payload[k] != '[' && payload[k] != '{')) continue;
    int depth = 0;
    bool inStr = false;
    size_t e = k;
    for (; e < len; e++) {
      char c = payload[e];
      if (inStr) {
        if (c == '\\') { e++; continue; }
        if (c == '"') inStr = false;
        continue;
      }
      if (c == '"') { inStr = true; continue; }
      if (c == '[' || c == '{') depth++;
      else if (c == ']' || c == '}') { depth--; if (depth == 0) { e++; break; } }
    }
    if (depth != 0) return false;
    *outStart = k;
    *outEnd = e;
    return true;
  }
  return false;
}

// local patch (diagnostics): log the start of a frame, control and non-ASCII bytes shown as '?'.
// Used for messages the firmware does not act on (slash, block_*, unknown types) so the node's
// own words reach the serial log. Never called for frames that can carry the private key.
static void logFrameHead(const char* tag, const char* label, const char* payload, size_t len,
                         size_t maxc) {
  char head[241];
  if (maxc > sizeof(head) - 1) maxc = sizeof(head) - 1;
  size_t n = len < maxc ? len : maxc;
  for (size_t i = 0; i < n; ++i) {
    unsigned char c = (unsigned char)payload[i];
    head[i] = (c < 0x20 || c > 0x7E) ? '?' : (char)c;
  }
  head[n] = 0;
  logf_(tag, "%s len=%u: %s", label, (unsigned)len, head);
}

static void handleMessage(const char* payload, size_t len) {
  mcxWdtFeed();
  gLastFrameMs = millis();
  if (!payload || len == 0 || len > MCX_MAX_JSON_BYTES) {
    logf_("RX", "ignored invalid text frame size=%u", (unsigned)len);
    return;
  }
  if (!mcxValidUtf8((const uint8_t*)payload, len)) {
    char head[49];
    const size_t take = len < 24 ? len : 24;
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < take; ++i) {
      uint8_t b = (uint8_t)payload[i];
      head[2 * i] = hx[b >> 4];
      head[2 * i + 1] = hx[b & 0x0F];
    }
    head[2 * take] = 0;
    logf_("RX", "rejected invalid UTF-8 frame (len=%u, head_hex=%s)",
          (unsigned)len, head);
    return;
  }

  // produce_block needs byte-exact canonical JSON -> custom parser
  static const char kProduce[] = "\"produce_block\"";
  if (len >= sizeof(kProduce)) {
    for (size_t i = 0; i + sizeof(kProduce) - 1 <= len; i++) {
      if (memcmp(payload + i, kProduce, sizeof(kProduce) - 1) == 0) {
        handleProduceBlock(payload, len);
        return;
      }
    }
  }

  // Streaming maze path (fix 1): if this message carries a "maze" array,
  // parse that array straight into a 1-byte-per-cell buffer and redact it
  // to [] before the generic parse, so the generic arena only ever sees
  // the small remainder. Falls back to the plain generic parse when the
  // message has no maze array or the maze is malformed; an oversize maze
  // (dim > MAX_MAZE_DIM) still redacts so the size field reaches the
  // oversize wait path in the handlers.
  JsonDocument doc;
  DeserializationError err;
  char* redacted = NULL;
  // local patch (use-after-free fix): the parsed JSON keeps NUMBER values as pointers into the
  // text it was parsed from, so the redacted copy must live until handleMessage returns.
  // Upstream freed it right after parsing, and the self-drawn maze path's allocations then
  // overwrote it before start/goal were read ("invalid start/goal coordinates").
  struct RedactedGuard {
    char** p;
    explicit RedactedGuard(char** pp) : p(pp) {}
    ~RedactedGuard() { if (*p) { free(*p); *p = NULL; } }
  } redactedGuard(&redacted);
  size_t mazeStart = 0, mazeEnd = 0;
  if (findMazeSpan(payload, len, &mazeStart, &mazeEnd)) {
    uint8_t* cells = NULL;
    int dim = 0;
    bool tooBig = false;
    bool sparseObj = payload[mazeStart] == '{';
    bool streamOk = sparseObj
        ? streamParseSparseMaze(payload + mazeStart, mazeEnd - mazeStart,
                                &cells, &dim, &tooBig)
        : streamParseMaze(payload + mazeStart, mazeEnd - mazeStart,
                          &cells, &dim, &tooBig);
    if (streamOk || tooBig || sparseObj) {
      if (streamOk) {
        clearStreamedMaze();
        gStreamCells = cells;
        gStreamDim = dim;
        gStreamValid = true;
      }
      // local patch: redact in place (no 52 KB copy). The receive buffer is the WebSockets library's own writable
      // heap buffer, valid until this callback returns; afterwards it is only read by the diagnostics (frame head).
      len = mazeRedactInPlace(const_cast<char*>(payload), len, mazeStart, mazeEnd);
      err = deserializeJson(doc, payload, len);
    } else {
      // local patch (diagnostic): the maze array was found but the streaming reader refused it,
      // so the whole frame goes to the generic parser (which runs out of memory on a big maze).
      logf_("RX", "maze stream parse REFUSED (span=%u sparse=%d tooBig=%d) -> full parse",
            (unsigned)(mazeEnd - mazeStart), (int)sparseObj, (int)tooBig);
      logFrameHead("RX", "maze head", payload + mazeStart, mazeEnd - mazeStart, 200);
      err = deserializeJson(doc, payload, len);
    }
  } else {
    err = deserializeJson(doc, payload, len);
  }
  if (err) {
    clearStreamedMaze();
    logf_("RX", "JSON error: %s (len=%u); check the installed WebSockets library frame limit",
          err.c_str(), (unsigned)len);
    {   // local patch (diagnostic): which message was it?
      char head[97];
      size_t hn = len < 96 ? len : 96;
      for (size_t i = 0; i < hn; i++) head[i] = (payload[i] >= 32 && payload[i] < 127) ? payload[i] : '.';
      head[hn] = 0;
      logf_("RX", "frame head: %s", head);
    }
    dumpFrameKeys("RX", payload, len);
    dumpFrameShape("RX", payload, len);
    return;
  }
  const char* type = doc["type"] | "";
  if (!*type) return;

  if (strcmp(type, "registered") == 0) {
    gRegistered = true;
    gRegFailStreak = 0;
    gPhase = PH_WAIT_MAZE;
    gConnectedMs = millis();
    gMazeAskDone = false;
    gBalance = (int64_t)(doc["confirmed_balance"] | 0LL);
    char balStr[32];
    formatMcx(gBalance, balStr, sizeof(balStr));
    logf_("REG", "registered OK (balance %s)", balStr);
  } else if (strcmp(type, "registration_failed") == 0) {
    gRegFailStreak++;
    logf_("REG", "FAILED: %s (streak %d, ts=%lld, ntp=%s)", doc["error"] | "?",
          gRegFailStreak, (long long)time(nullptr),
          gNtpOk ? "ok" : (gNtpDead ? "dead" : "wait"));
    if (!gNtpOk)
      logf_("REG", "clock not synced yet - this is usually the timestamp, not a ban; waiting for NTP on reconnect");
    doReconnect("registration failed");
  } else if (strcmp(type, "memory_challenge_request") == 0) {
    const char* seed = doc["seed"] | (const char*)"";
    uint32_t memSize = (uint32_t)(doc["memory_size"] | 8388608);
    size_t sl = strlen(seed);
    size_t outl = 0;
    if (!*seed || sl >= sizeof(gChalSeedB64) ||
        mcxBase64Decode(gChalSeed, sizeof(gChalSeed), &outl,
                              (const unsigned char*)seed, sl) != 0 ||
        outl != 32) {
      logf_("CHAL", "bad challenge seed");
      doReconnect("bad challenge");
      return;
    }
    if (memSize > MAX_MEM_CHALLENGE_BYTES) {
      logf_("CHAL", "memory_size %u exceeds cap", (unsigned)memSize);
      doReconnect("challenge too big");
      return;
    }
    memcpy(gChalSeedB64, seed, sl + 1);
    for (int i = 0; i < 8; i++)
      gChalSeedWords[i] = ((uint32_t)gChalSeed[i*4] << 24) |
                          ((uint32_t)gChalSeed[i*4+1] << 16) |
                          ((uint32_t)gChalSeed[i*4+2] << 8) |
                          (uint32_t)gChalSeed[i*4+3];
    gChalMemSize = memSize;
    gChalProduced = 0;
    gChalCounter = 0;
    gChalStartMs = millis();
    gChalNextLogPct = 25;
    gRegisterSentMs = 0;  // challenge has its own 55 s timer; register timer must not kill it
    if (gChalOuterInit) ((void)0);
    mcxSha256Init(&gChalOuter);
    gChalOuterInit = true;
    gChalPending = true;
    gPhase = PH_CHALLENGE;
    gChalHw = mcxChalHwProbe(gChalSeedWords);
    logf_("CHAL", "computing %u bytes commitment (%s inner + software outer, node expiry 60s)...",
          (unsigned)memSize, gChalHw ? "HW SHA" : "software");
  } else if (strcmp(type, "error") == 0) {
    const char* m = doc["message"] | "";
    logf_("RX", "server error: %s", m);
    if (strstr(m, "Maze already in use")) {
      logf_("RX", "HINT: this key/miner_id already has a live session on this "
            "node - use a dedicated ESP key or close the other session.");
      gRegFailStreak = 3;
      doReconnect("maze in use");
    } else if (strcmp(doc["code"] | "", "auth_required") == 0 ||
               strstr(m, "not authenticated")) {
      sendRegister();
    } else if (gPhase == PH_MINE) {
      requestResync("server error");
    }
  } else if (strcmp(type, "maze_init") == 0) {
    handleMazeInit(doc);
  } else if (strcmp(type, "maze_state") == 0) {
    handleMazeState(doc);
  } else if (strcmp(type, "maze_move_ack") == 0) {
    handleMoveAck(doc);
  } else if (strcmp(type, "wall_hit") == 0) {
    handleWallHit(doc);
  } else if (strcmp(type, "wall_hit_solved") == 0) {
    handleWallSolved(doc);
  } else if (strcmp(type, "balance") == 0) {
    // Reply to our get_balance poll — the live on-chain balance. (The node
    // reports 0 in the "registered" message, so this poll is the real
    // figure; it corrects itself within BALANCE_POLL_MS of registering.)
    if (!doc["error"].isNull()) {
      logf_("BAL", "balance request failed: %s", doc["error"] | "?");
    } else {
      gBalance = (int64_t)(doc["balance"] | 0LL);
      char balStr[32];
      formatMcx(gBalance, balStr, sizeof(balStr));
      logf_("BAL", "balance = %s", balStr);
    }
  } else if (strcmp(type, "wallet_update") == 0) {
    // Pushed balance update, if the node ever sends one: accept either
    // field name, log only when the value actually changed.
    int64_t bal = -1;
    if (!doc["balance"].isNull()) bal = (int64_t)doc["balance"].as<int64_t>();
    else if (!doc["confirmed_balance"].isNull()) bal = (int64_t)doc["confirmed_balance"].as<int64_t>();
    if (bal >= 0 && bal != gBalance) {
      gBalance = bal;
      char balStr[32];
      formatMcx(gBalance, balStr, sizeof(balStr));
      logf_("BAL", "balance = %s", balStr);
    }
  } else if (strcmp(type, "slash") == 0) {
    // local patch: the node penalises a miner that was picked for a block and did not return it
    // signed in time. Print what it says (reason / amount / height) instead of dropping it.
    logFrameHead("SLASH", "slash", payload, len, 230);
  } else if (strcmp(type, "block_height_update") == 0 ||
             strcmp(type, "block_accepted") == 0) {
    // local patch: show the node's block bookkeeping (at most once a second) so the log has
    // block heights and winners to line up with our own events.
    static uint32_t lastBlockLogMs = 0;
    uint32_t nowMs = millis();
    if (nowMs - lastBlockLogMs >= 1000 || lastBlockLogMs == 0) {
      lastBlockLogMs = nowMs ? nowMs : 1;
      logFrameHead("BLOCK", type, payload, len, 200);
    }
  } else if (strcmp(type, "uptime_ping") == 0) {
    // keepalive — ignore (frame time already recorded)
  } else {
    logf_("RX", "unhandled type '%s'", type);
    logFrameHead("RX", "unhandled head", payload, len, 200);
  }
  clearStreamedMaze();  // consumed by adoptMazeArr, or dropped if unused
}

static void onWsEvent(WStype_t type, uint8_t* payload, size_t len) {
  switch (type) {
    case WStype_CONNECTED: {
      gWsUp = true;
      gConnectedSinceBegin = true;
      gConnectedMs = millis();
      gLastFrameMs = millis();
      gMazeAskDone = false;
      logf_("WS", "connected to %s:%d", gNodeHost, (int)gNodePort);
      // Wait briefly for NTP before the first register: registering with
      // an unsynced clock gets "Invalid signature or banned" (the node
      // checks timestamp +/-120 s first) and loops. The socket stays up
      // while waiting; registerTick() sends once NTP syncs. After
      // NTP_REGISTER_WAIT_MS (or NTP declared dead) register anyway so a
      // blocked UDP 123 can never stall the miner forever.
      gRegisterSentMs = 0;
      if (!gNtpOk && !gNtpDead) {
        gRegisterDeferred = true;
        gRegisterWaitStartMs = millis();
        logf_("WS", "connected - waiting for NTP before register (max %lus)",
              (unsigned long)(NTP_REGISTER_WAIT_MS / 1000));
      } else {
        if (gNtpDead) logf_("WS", "WARNING: registering with unsynced clock (no NTP) - node may reject timestamp");
        sendRegister();
      }
      break;
    }
    case WStype_DISCONNECTED: {
      bool wasUp = gWsUp;
      gWsUp = false;
      gRegistered = false;
      gRegisterSentMs = 0;
      gRegisterDeferred = false;
      gChalStartMs = 0;
      gHasMaze = false;
      gHasGhost = false;
      gAwait = AWAIT_NONE;
      gChalPending = false;
      gChalHw = false;
      mcxChalHwRelease();
      if (gChalOuterInit) { ((void)0); gChalOuterInit = false; }
      gPowPending = false;
      gHasPrev = false;
      gMazeAskDone = false;
      gPhase = PH_WS;
      // Transport detail, bounded: never %s a raw payload (not guaranteed
      // NUL-terminated). Library redials automatically; no timer to arm.
      logf_("WS", "disconnected (wasUp=%d)", wasUp ? 1 : 0);
      break;
    }
    case WStype_TEXT:
      handleMessage((const char*)payload, len);
      break;
    case WStype_PING:
    case WStype_PONG:
      gLastFrameMs = millis();
      break;
    case WStype_ERROR: {
      // Length-delimited hex prefix: payload is NOT NUL-terminated, so %s
      // would overread into adjacent memory (garbage/crash class).
      char ehex[65];
      size_t ecopy = (payload && len < 32) ? len : (payload ? 32 : 0);
      for (size_t i = 0; i < ecopy; i++) {
        ehex[i * 2] = "0123456789abcdef"[(payload[i] >> 4) & 0xF];
        ehex[i * 2 + 1] = "0123456789abcdef"[payload[i] & 0xF];
      }
      ehex[ecopy * 2] = 0;
      logf_("WS", "socket error len=%u head=%s (TCP refused/reset/DNS/handshake?)",
            (unsigned)len, ecopy ? ehex : "-");
      break;
    }
    default:
      break;
  }
}
// ======= WATCHDOGS =======
static void mcxWdtInit() {
#if defined(ESP_ARDUINO_VERSION) && ESP_ARDUINO_VERSION >= ESP_ARDUINO_VERSION_VAL(3, 0, 0)
  esp_task_wdt_config_t cfg;
  cfg.idle_core_mask = 0;
  cfg.trigger_panic = true;
  cfg.timeout_ms = WDT_TIMEOUT_S * 1000;
  if (esp_task_wdt_reconfigure(&cfg) != ESP_OK) esp_task_wdt_init(&cfg);
#else
  (void)esp_task_wdt_init(WDT_TIMEOUT_S, true);   // ignore "already inited"
#endif
  esp_err_t e = esp_task_wdt_add(NULL);           // subscribe loopTask
  if (e != ESP_OK && e != ESP_ERR_INVALID_ARG)
    logf_("WDT", "add failed (%d)", (int)e);
  logf_("WDT", "task watchdog armed (%ds, panic->reboot)", WDT_TIMEOUT_S);
}

static void wifiWatchdog(uint32_t now) {
  if (WiFi.status() == WL_CONNECTED) {
    if (gWifiState != WIFI_UP) {
      logf_("WIFI", "connected, rssi=%d", (int)WiFi.RSSI());
      if (gWsUp) doReconnect("wifi recovered");   // force clean re-register
    }
    gWifiState = WIFI_UP;
    gWifiBackoffMs = 0;
    gWifiRetryAtMs = 0;
    return;
  }
  // not connected
  if (gWifiState == WIFI_UP) {
    // link just dropped
    logf_("WIFI", "link lost");
    gWifiState = WIFI_ATTEMPT;
    gWifiAttemptMs = now;
    if (gWsUp) doReconnect("wifi lost");
    mcxWdtFeed();
    logf_("WIFI", "reconnect: disconnect+begin");
    Serial.flush();
    WiFi.disconnect();
    mcxWdtFeed();
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    mcxWdtFeed();
    return;
  }
  if (gWifiState == WIFI_ATTEMPT) {
    if ((now - gWifiAttemptMs) >= WIFI_CONNECT_TIMEOUT_MS) {
      mcxWdtFeed();
      logf_("WIFI", "attempt timeout: disconnect");
      Serial.flush();
      WiFi.disconnect();
      mcxWdtFeed();
      gWifiBackoffMs = (gWifiBackoffMs == 0) ? WS_RECONNECT_MIN_MS : gWifiBackoffMs * 2;
      if (gWifiBackoffMs > WIFI_MAX_BACKOFF_MS) gWifiBackoffMs = WIFI_MAX_BACKOFF_MS;
      gWifiRetryAtMs = now + gWifiBackoffMs;
      gWifiState = WIFI_BACKOFF;
      logf_("WIFI", "attempt failed - next try in %lums", (unsigned long)gWifiBackoffMs);
    }
    return;
  }
  // WIFI_BACKOFF
  if (DUE(gWifiRetryAtMs)) {
    gWifiState = WIFI_ATTEMPT;
    gWifiAttemptMs = now;
    mcxWdtFeed();
    logf_("WIFI", "retrying connect: begin");
    Serial.flush();
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    mcxWdtFeed();
  }
}

static void wsWatchdog(uint32_t now) {
  // silence: no frames (incl. pings) for too long
  if (gWsUp && gRegistered && (now - gLastFrameMs) > WS_SILENCE_TIMEOUT_MS) {
    doReconnect("silence timeout");
    return;
  }
  // Challenge stall: its own timer from challenge receipt. The node
  // expires the challenge after 60 s, so give up at 55 s and retry clean
  // instead of sending a stale commitment. Crucially this is separate
  // from the register timer: 8 MiB of software SHA in Wokwi takes ~35 s,
  // which used to trip the 35 s register timeout mid-computation.
  if (gWsUp && gChalPending && gChalStartMs != 0 &&
      (now - gChalStartMs) > CHALLENGE_TIMEOUT_MS) {
    doReconnect("challenge deadline");
    return;
  }
  // register stall (not while computing the challenge, not while
  // deferred waiting for NTP)
  if (gWsUp && !gRegistered && !gChalPending && gRegisterSentMs != 0 &&
      (now - gRegisterSentMs) > REGISTER_TIMEOUT_MS) {
    doReconnect("register timeout");
    return;
  }
  // waiting for first maze: ask explicitly once, then reconnect —
  // unless the maze is known-oversize (adoptMazeArr said so): then idle
  // loudly until shrink brings it back instead of spinning reconnects.
  if (gWsUp && gRegistered && gPhase == PH_WAIT_MAZE && !gHasMaze &&
      (now - gConnectedMs) > MAZE_WAIT_TIMEOUT_MS) {
    if (gMazeTooBig) {
      static uint32_t lastBigLog = 0;
      if ((now - lastBigLog) > 30000) {
        lastBigLog = now;
        logf_("MAZE", "waiting: chain maze exceeds firmware cap %d; probing for a smaller maze", MAX_MAZE_DIM);
      }
      if (gAwait == AWAIT_NONE) {
        sendGetMazeState();
        gConnectedMs = now;
      }
      // Keep falling through so an outstanding maze-state request reaches the
      // normal await timeout; never hammer the node while a request is pending.
    } else {
      if (!gMazeAskDone) {
        gMazeAskDone = true;
        sendGetMazeState();
        gConnectedMs = now;               // second window for the reply
        return;
      }
      doReconnect("no maze_init");
      return;
    }
  }
  // Reconnects are owned by the library (setReconnectInterval). This branch
  // must NEVER call begin() again (see doReconnect). It only guarantees the
  // one-time begin once WiFi is up, plus a rate-limited "still down" note so
  // a silent stall is distinguishable from a quiet-but-working link.
  if (!gWsUp && WiFi.status() == WL_CONNECTED) {
    wsEnsureBegun();
    static uint32_t lastDownLog = 0;
    if ((now - lastDownLog) > 30000) {
      lastDownLog = now;
      logf_("WS", "link down, library retrying %s:%d/ws (wifi %s, ntp %s)...",
            gNodeHost, (int)gNodePort,
            WiFi.localIP().toString().c_str(), gNtpOk ? "ok" : (gNtpDead ? "dead" : "wait"));
    }
  }


  // awaiting-reply timeouts
  if (gAwait != AWAIT_NONE) {
    uint32_t timeout = MOVE_ACK_TIMEOUT_MS;
    if (gAwait == AWAIT_MAZE_STATE) timeout = MAZE_STATE_TIMEOUT_MS;
    else if (gAwait == AWAIT_POW) timeout = POW_ACK_TIMEOUT_MS;
    if ((now - gAwaitStartMs) > timeout) {
      gAwaitFails++;
      logf_("AWAIT", "timeout (kind=%d, fails=%d)", gAwait, gAwaitFails);
      gAwait = AWAIT_NONE;
      if (gAwaitFails >= MAX_CONSECUTIVE_FAILS) {
        gAwaitFails = 0;
        doReconnect("await stall");
      } else if (gPhase == PH_MINE) {
        requestResync("await timeout");
      }
    }
  }
}

static void heapWatchdog(uint32_t now) {
  static uint32_t lastCheck = 0;
  if ((now - lastCheck) < 5000) return;
  lastCheck = now;
  uint32_t h = ESP.getFreeHeap();
  if (h < MIN_FREE_HEAP) {
    logf_("HEAP", "CRITICAL %u < %u - rebooting", (unsigned)h, (unsigned)MIN_FREE_HEAP);
    delay(50);
    ESP.restart();
  }
  if (gPhase == PH_MINE && (now - gLastHbLogMs) > 30000) {
    gLastHbLogMs = now;
    logf_("HB", "heap=%u pos=(%d,%d,%d) nonce=%lld eps=%.2f ws=%d/%u/%u/%d stk=%u",
          (unsigned)h, gCur[0], gCur[1], gCur[2], (long long)gNonce, (double)gEps,
          webSocket.dbgRxState(), webSocket.dbgFragLen(), webSocket.dbgFragGot(),
          webSocket.dbgAvail(), (unsigned)uxTaskGetStackHighWaterMark(NULL));
  }
}

static void ntpWatchdog(uint32_t now) {
  time_t t = time(nullptr);
  if (t > 1600000000) {
    if (!gNtpOk) logf_("NTP", "synced: %lld", (long long)t);
    gNtpOk = true;
    return;
  }
  if (gNtpWaitStartMs == 0) gNtpWaitStartMs = now;
  if ((now - gNtpWaitStartMs) > NTP_MAX_WAIT_MS) {
    // ISOLATED-LAN: no NTP reachable (offline LAN). Rebooting here used to
    // loop forever; instead proceed WITHOUT time sync and say so loudly.
    // Registration needs +/-120s-accurate time, so expect the node to
    // reject registration until the clock is fixed — but transport,
    // handshake and diagnostics below now work and show the real stage.
    if (!gNtpDead) {
      gNtpDead = true;
      logf_("NTP", "no sync after %lums - proceeding WITHOUT time sync "
            "(registration needs valid time; fix NTP for mining)",
            (unsigned long)NTP_MAX_WAIT_MS);
    }
  }
}
// Send the deferred register once the clock is valid (or the wait cap
// expires / NTP is declared dead, so blocked UDP 123 cannot stall us).
static void registerTick(uint32_t now) {
  if (!gWsUp || gRegistered || !gRegisterDeferred) return;
  if (gNtpOk || gNtpDead ||
      (now - gRegisterWaitStartMs) > NTP_REGISTER_WAIT_MS) {
    if (!gNtpOk)
      logf_("WS", "NTP wait over - registering with unsynced clock (node may reject timestamp)");
    else
      logf_("WS", "NTP synced - registering now");
    sendRegister();
  }
}

// ======= DEFERRED HEAVY WORK (time-sliced) =======
static void challengeTick() {
  if (!gChalPending || !gChalOuterInit) return;
  uint32_t t0 = millis();
  if (gChalMemSize % 64 == 0) {
    // Fast exact path (see mcxSha256ChallengePair). Long slice: the old
    // 8 ms slice + loop overhead wasted ~20% of an already slow emulated
    // CPU and pushed 8 MiB past the register timeout.
    while (gChalProduced < gChalMemSize) {
#if MCX_HW_SHA256
      if (gChalHw) {
        uint32_t w[16];
        if (mcxHwSha256ChallengeInner(gChalSeedWords,
                                      (uint32_t)gChalCounter, w) &&
            mcxHwSha256ChallengeInner(gChalSeedWords,
                                      (uint32_t)gChalCounter + 1, w + 8)) {
          mcxSha256CompressFast8(gChalOuter.h, w);
          gChalOuter.len += 64;
        } else {
          // HW failed mid-challenge: outer state is untouched for
          // this pair, so redo it in software and stay software.
          gChalHw = false;
          mcxChalHwRelease();
          logf_("CHAL", "HW SHA failed at %u/%u bytes - software fallback",
                (unsigned)gChalProduced, (unsigned)gChalMemSize);
          mcxSha256ChallengePair(&gChalOuter, gChalSeedWords,
                                 (uint32_t)gChalCounter);
        }
      } else
#endif
      {
        mcxSha256ChallengePair(&gChalOuter, gChalSeedWords,
                               (uint32_t)gChalCounter);
      }
      gChalCounter += 2;
      gChalProduced += 64;
      if ((gChalCounter & 0x7F) == 0) {
        mcxWdtFeed();
        if ((millis() - t0) > CHALLENGE_SLICE_MS) break;
      }
    }
  } else {
    uint8_t inbuf[40], inner[32];
    memcpy(inbuf, gChalSeed, 32);
    while (gChalProduced < gChalMemSize) {
      for (int i = 0; i < 8; i++)
        inbuf[32 + i] = (uint8_t)((gChalCounter >> (56 - 8 * i)) & 0xFF);
      mcxSha256(inbuf, 40, inner);
      mcxSha256Update(&gChalOuter, inner, 32);
      gChalCounter++;
      gChalProduced += 32;
      if ((gChalCounter & 0x3F) == 0) {
        mcxWdtFeed();
        if ((millis() - t0) > CHALLENGE_SLICE_MS) break;
      }
    }
  }
  if (gChalMemSize > 0 && gChalProduced < gChalMemSize) {
    uint32_t pct = (uint32_t)((uint64_t)gChalProduced * 100 / gChalMemSize);
    if (pct >= gChalNextLogPct) {
      logf_("CHAL", "commitment %lu%% (%lums elapsed)",
            (unsigned long)pct,
            (unsigned long)(millis() - gChalStartMs));
      gChalNextLogPct += 25;
    }
  }
  if (gChalProduced >= gChalMemSize) {
    uint8_t digest[32];
    mcxSha256Final(&gChalOuter, digest);
    ((void)0);
    gChalOuterInit = false;
    gChalPending = false;
    gChalHw = false;
    mcxChalHwRelease();
    char b64[48];
    size_t olen = 0;
    mcxBase64Encode((unsigned char*)b64, sizeof(b64), &olen, digest, 32);
    b64[olen] = 0;
    char out[320];
    int n = snprintf(out, sizeof(out),
        "{\"type\":\"memory_challenge_response\",\"miner_id\":\"%s\","
        "\"seed\":\"%s\",\"commitment\":\"%s\"}",
        gMinerId, gChalSeedB64, b64);
    if (n <= 0 || n >= (int)sizeof(out) || !wsSend(out, (size_t)n)) {
      logf_("CHAL", "commitment response TX failed");
      doReconnect("challenge response TX failed");
      return;
    }
    gRegisterSentMs = millis();   // reuse register timer for the reply window
    gPhase = PH_REGISTER;
    logf_("CHAL", "commitment response queued (%u bytes hashed in %lums)", (unsigned)gChalMemSize, (unsigned long)(millis() - gChalStartMs));
  }
}

static void powTick() {
  if (!gPowPending) return;
  uint32_t now = millis();
  if ((now - gPowStartMs) > POW_MAX_SOLVE_MS) {
    logf_("POW", "solve timeout after %lums", (unsigned long)POW_MAX_SOLVE_MS);
    gPowPending = false;
    requestResync("pow timeout");
    return;
  }
  // top `gPowDiff` bits of sha256(seed || decimal(nonce)) must be zero
  char seedN[176];
  int seedLen = snprintf(seedN, sizeof(seedN), "%s", gPowSeed);
  uint32_t t0 = now;
  while (!gPowSolved && (millis() - t0) < 8) {
    char tail[24];
    int tn = snprintf(tail, sizeof(tail), "%llu", (unsigned long long)gPowNonce);
    uint8_t digest[32];
    // sha256(seed || nonce) computed in two updates
    McxSha256Ctx c;
    mcxSha256Init(&c);
    mcxSha256Update(&c, (const uint8_t*)seedN, (size_t)seedLen);
    mcxSha256Update(&c, (const uint8_t*)tail, (size_t)tn);
    mcxSha256Final(&c, digest);
    ((void)0);
    // check top `diff` bits zero
    int fullBytes = gPowDiff / 8;
    int remBits = gPowDiff % 8;
    bool ok = true;
    for (int i = 0; i < fullBytes && ok; i++)
      if (digest[i] != 0) ok = false;
    if (ok && remBits && (digest[fullBytes] >> (8 - remBits)) != 0) ok = false;
    if (ok) { gPowSolved = true; break; }
    gPowNonce++;
    if ((gPowNonce & 0x3FF) == 0) esp_task_wdt_reset();
  }
  if (gPowSolved) {
    gPowPending = false;
    logf_("POW", "solved nonce=%llu", (unsigned long long)gPowNonce);
    sendWallSolve();
  }
}
// ======= MINING TICK =======
static void miningTick(uint32_t now) {
  if (gPhase != PH_MINE || !gHasMaze || gAwait != AWAIT_NONE) return;
  // A wall-hit PoW is being solved: the node rejects ALL moves with a
  // repeat wall_hit while _pending_pow is set, so sending would only
  // reset our PoW nonce counter (livelock). Wait for wall_hit_solved.
  if (gPowPending) return;

#if MCX_HAVE_LLM
  if (gLlmNeedScore) {
    gLlmNeedScore = false;
    if (gLlmReady) gLlmPref = (int8_t)llmScoreDirections();
    else gLlmPref = -1;
  }
#endif

  if ((int32_t)(now - gNextMoveMs) < 0) return;

  clearBfsModes();  // a stale fallback flag must never leak into this tick
  int nextCell[3];
  mcxWdtFeed();
  int rc = bfsFirstStep(gCur, gGoal, nextCell);
  mcxWdtFeed();
  int bfsMode = 0;  // 0 normal, 1 ignore ghost, 2 ignore sealed, 3 ignore both
  if (rc < 0 && gHasGhost) {
    gBfsIgnoreGhost = true;
    rc = bfsFirstStep(gCur, gGoal, nextCell);
    if (rc >= 0) bfsMode = 1;
    else gBfsIgnoreGhost = false;
  }
  if (rc < 0) {
    gBfsIgnoreSealed = true;
    rc = bfsFirstStep(gCur, gGoal, nextCell);
    if (rc >= 0) bfsMode = 2;
    else {
      gBfsIgnoreGhost = true;
      rc = bfsFirstStep(gCur, gGoal, nextCell);
      if (rc >= 0) bfsMode = 3;
      else clearBfsModes();
    }
  }
  if (rc < 0) {
    // No path even ignoring the ghost and reported-sealed cells: the
    // node's own maze is disconnected for this miner (run-1 root cause:
    // the node sealed the only bridge after checking the path on the
    // mutated maze, not the base maze). Do NOT reconnect-spin — a new
    // connection gets the same maze. Stay registered (the lottery is
    // size-based, blocks still come) and slow-poll state so a maze
    // change (e.g. a node restart clears the in-memory sealed set)
    // resumes mining immediately.
    gNoPathCount++;
    if (gNoPathCount > NO_PATH_RESYNC_LIMIT) {
      logf_("MOVE", "no path (count=%d) even ignoring sealed cells - slow-polling state, staying registered", gNoPathCount);
      gNextMoveMs = now + NO_PATH_SLOW_POLL_MS;
      requestResync("no path (slow poll)");
    } else {
      requestResync("no path");
      gNextMoveMs = now + 3000;
    }
    return;
  }
  gNoPathCount = 0;
  if (bfsMode > 0) {
    logf_("MOVE", "fallback BFS mode=%d (1=ignore ghost, 2=ignore sealed, 3=both)", bfsMode);
  }
  if (rc == 0) {
    // local view says cur == goal — server state must advance us
    clearBfsModes();
    requestResync("cur == goal");
    gNextMoveMs = now + 2000;
    return;
  }

  int bfsDir = -1;
  int dx = nextCell[0] - gCur[0];
  int dy = nextCell[1] - gCur[1];
  int dz = nextCell[2] - gCur[2];
  for (int d = 0; d < 6; d++)
    if (kDirDx[d] == dx && kDirDy[d] == dy && kDirDz[d] == dz) { bfsDir = d; break; }
  if (bfsDir < 0) { clearBfsModes(); gNextMoveMs = now + 1000; return; }

  int open[6];
  computeOpen(open);
  int dir = aiChoose(bfsDir, open);
  if (dir < 0) { clearBfsModes(); gNextMoveMs = now + 500; return; }

  const int targetX = gCur[0] + kDirDx[dir];
  const int targetY = gCur[1] + kDirDy[dir];
  const int targetZ = gCur[2] + kDirDz[dir];
  if (!inBounds(targetX, targetY, targetZ) || !isOpen(targetX, targetY, targetZ)) {
    gHasPrev = false;
    clearBfsModes();
    requestResync("planner selected invalid local step");
    gNextMoveMs = millis() + 1000;
    return;
  }

  // remember learning context for the ack
  gPrevA = dir;
  aiFeatures(open, dir, gPrevPhi);
  gHasPrev = true;
  gPrevDist = manhattan(gCur, gGoal);

  if (!sendMove(dir)) {
    gHasPrev = false;
    clearBfsModes();
    gNextMoveMs = now + 1000;
    return;
  }
  gAwait = AWAIT_MOVE;
  gAwaitStartMs = now;
  logf_("MOVE", "-> %s from=(%d,%d,%d) to=(%d,%d,%d) dim=%d bfs=%s eps=%.2f llm=%d",
        kDirName[dir], gCur[0], gCur[1], gCur[2],
        targetX, targetY, targetZ, gDim, kDirName[bfsDir],
        (double)gEps, (int)gLlmPref);
  clearBfsModes();
}
// ======= LOOP =======
static void identitySelfPrint() {
  logf_("BOOT", "Munex ESP miner - chain=%d node=%s:%d", MCX_CHAIN_ID,
        MCX_NODE_HOST, MCX_NODE_PORT);
  logf_("BOOT", "heap=%u psram=%u", (unsigned)ESP.getFreeHeap(),
        (unsigned)ESP.getFreePsram());
}

// Reset-reason name for the boot diagnostic (fix 8): tells a power
// brownout (POWERON_RESET / BROWNOUT) apart from a watchdog panic or a
// software restart on real hardware.
static const char* resetReasonName(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_UNKNOWN: return "UNKNOWN";
    case ESP_RST_POWERON: return "POWERON_RESET";
    case ESP_RST_EXT: return "EXT_RESET";
    case ESP_RST_SW: return "SW_CPU_RESET";
    case ESP_RST_PANIC: return "PANIC";
    case ESP_RST_INT_WDT: return "INT_WDT";
    case ESP_RST_TASK_WDT: return "TASK_WDT";
    case ESP_RST_WDT: return "WDT";
    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_BROWNOUT: return "BROWNOUT";
    case ESP_RST_SDIO: return "SDIO";
    default: return "OTHER";
  }
}

// local patch (stack): defines getArduinoLoopTaskStackSize(), overriding the core's weak 8 KB one.
// Kept next to setup(): placed earlier, Arduino's prototype generator treats it as the first function.
static volatile bool gSetupDone = false;
static volatile const char* gSetupStage = "boot";
static volatile uint32_t gSetupStageMs = 0;
static void setupWorkerTask(void* arg);

SET_LOOP_TASK_STACK_SIZE(MCX_LOOP_STACK_BYTES);

void setup() {
  pinMode(MCX_STEP_LED_PIN, OUTPUT);
  digitalWrite(MCX_STEP_LED_PIN, LOW);
  Serial.begin(115200);
  // Let the 3V3 rail settle after USB enumeration / flash reset before the
  // RF calibration current spike in WiFi start.
  delay(1000);
  Serial.println();
  logf_("BOOT", "reset reason: %s", resetReasonName(esp_reset_reason()));
  identitySelfPrint();
  if (!WIFI_SSID[0] || !WIFI_PASSWORD[0] ||
      strcmp(WIFI_SSID, "CHANGE_ME_WIFI_SSID") == 0 ||
      strcmp(WIFI_PASSWORD, "CHANGE_ME_WIFI_PASSWORD") == 0 ||
      strcmp(WIFI_SSID, "YOUR WIFI SSID") == 0 ||
      strcmp(WIFI_PASSWORD, "YOUR WIFI PASSWORD") == 0) {
    logf_("BOOT", "ERROR: set WIFI_SSID and WIFI_PASSWORD in esp.ino before flashing");
    while (true) { delay(1000); }
  }

  // WIFI-MODE WEDGE FIX (2026-12-22 real board, psram=0): the old order
  // derived identity (NVS), armed the task WDT, preallocated ~35KB of maze
  // buffers and ran the hash self-test BEFORE WiFi, then called
  // WiFi.persistent(false) + WiFi.mode(WIFI_STA). Board wedged inside
  // mode() (stage wifi-mode, heap 152200, never reached begin/connecting).
  // mode() bundles esp_wifi_init (NVS + buffers + wifi task),
  // esp_wifi_set_storage(RAM) for persistent(false), netif creation,
  // esp_wifi_set_mode, protocol checks and esp_wifi_start (PHY/RF
  // calibration from NVS cal data). New order gives the WiFi driver first
  // claim on a clean heap and uses the minimal proven Arduino sequence:
  // erase only the PHY cal namespace (Espressif's documented remedy to
  // force full calibration; miner key in NVS is untouched), then
  // WiFi.begin() alone (implicit STA mode/start/connect). Identity, maze
  // buffers and the rest run after WiFi start has returned. The worker
  // task + loop() heartbeat/restart guard stay, so a wedge still names
  // its stage instead of dying in TASK_WDT. Task WDT is armed on
  // loopTask in loop() once setup completes (mcxWdtInit subscribes the
  // calling task, so it must not run in the worker).
  gSetupStage = "wifi-phy-erase";
  gSetupStageMs = millis();
  if (xTaskCreatePinnedToCore(setupWorkerTask, "mcx-setup", 12288, (void*)1, 1,
                              NULL, 1) != pdPASS) {
    logf_("BOOT", "setup worker create failed - running setup inline");
    setupWorkerTask(NULL);
  }
}

// Stage marker: printed BEFORE the blocking call (flushed), so the last
// serial line always names the blocker on real hardware.
static void setupStage(const char* name) {
  gSetupStage = name;
  gSetupStageMs = millis();
  logf_("BOOT", "setup stage: %s (heap %u, largest %u)", name,
        (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  Serial.flush();
}

static void setupWorkerTask(void* arg) {  // arg non-NULL = own task
  setupStage("wifi-phy-erase");
#if MCX_HAVE_PHY_ERASE
  {
    esp_err_t e = esp_phy_erase_cal_data_in_nvs();
    logf_("BOOT", "phy cal erase err=%d (full RF calibration on wifi start)",
          (int)e);
    Serial.flush();
  }
#endif
  delay(100);
  WiFi.setSleep(false);  // pre-start: only sets the ps flag for STA start
  gWifiState = WIFI_ATTEMPT;
  gWifiAttemptMs = millis();
  setupStage("wifi-begin");
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  logf_("WIFI", "connecting to %s ... (heap %u, largest %u)", WIFI_SSID,
        (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  Serial.flush();
  WiFi.setAutoReconnect(false);          // watchdog owns reconnection
  // Cap TX power after start: calibration already ran, this lowers the
  // transmit current spikes that brown out weak USB/regulator setups.
  logf_("WIFI", "tx power cap 15dBm ok=%d", (int)WiFi.setTxPower(WIFI_POWER_15dBm));

  setupStage("ntp-config");
  configTime(0, 0, "pool.ntp.org", "time.google.com", "time.nist.gov");
  gNtpWaitStartMs = millis();
  gPhase = PH_WIFI;

  setupStage("identity");
  uECC_set_rng(mcxUeccRng);
  if (!deriveIdentity(nullptr)) {
    logf_("BOOT", "identity failure - halt (fix MCX_PRIVKEY_HEX / micro-ecc secp256k1)");
    while (true) { delay(1000); }
  }

  setupStage("maze-buffers");
  if (!ensureMazeCap(18 * 18 * 18) || !ensureBfsCap(18 * 18 * 18))
    logf_("BOOT", "maze buffer prealloc failed (heap %u)", (unsigned)ESP.getFreeHeap());
  else
    logf_("BOOT", "maze buffers preallocated for 5832 cells (heap %u, largest block %u)",
          (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  blockHashSelfTest();

#if MCX_HAVE_LLM
  setupStage("llm-init");
  gLlmReady = llmInit();
#else
  logf_("LLM", "headers not found - learner-only mode");
#endif

  setupStage("ws-config");
  webSocket.onEvent(onWsEvent);
  webSocket.setReconnectInterval(WS_RECONNECT_MIN_MS);

  gSetupStage = "done";
  gSetupDone = true;
  logf_("BOOT", "setup complete");
  Serial.flush();
  if (arg) vTaskDelete(NULL);  // inline fallback must not delete loopTask
}

void loop() {
  static bool wdtArmed = false;
  if (gSetupDone && !wdtArmed) {
    mcxWdtInit();  // subscribes loopTask (calling task)
    wdtArmed = true;
  }
  if (wdtArmed) esp_task_wdt_reset();
  uint32_t now = millis();
  if (!gSetupDone) {
    // Setup worker still running (WiFi start / LLM init may block there).
    // Feed the watchdog, heartbeat the stage, and restart cleanly if one
    // stage is wedged >60s instead of dying silently in TASK_WDT.
    static uint32_t lastSetupLogMs = 0;
    uint32_t stageAge = now - gSetupStageMs;
    if (now - lastSetupLogMs >= 5000) {
      lastSetupLogMs = now;
      logf_("BOOT", "setup waiting: stage=%s for %lums (heap %u)",
            gSetupStage, (unsigned long)stageAge,
            (unsigned)ESP.getFreeHeap());
      Serial.flush();
    }
    const uint32_t stageLimitMs =
        (strcmp((const char*)gSetupStage, "wifi-begin") == 0 ||
         strcmp((const char*)gSetupStage, "wifi-phy-erase") == 0) ? 20000u : 60000u;
    if (stageAge > stageLimitMs) {
      logf_("BOOT", "setup stage %s stuck %lums - restarting "
                    "(check power supply, board flash/PSRAM settings; "
                    "erase flash if PHY calibration NVS is corrupt)",
            gSetupStage, (unsigned long)stageAge);
      Serial.flush();
      delay(100);
      ESP.restart();
    }
    delay(10);
    return;
  }
  const uint32_t loopStartMs = now;
  const char* stage = "wifi";
  uint32_t stageStartMs = now;
  // Slow-stage diagnostic: if one tick ever blocks again, the log names it
  // instead of only showing TASK_WDT after reboot.
  auto stageDone = [&](const char* next) {
    uint32_t t = millis();
    if ((uint32_t)(t - stageStartMs) > 5000u)
      logf_("LOOP", "slow stage %s took %lums", stage, (unsigned long)(t - stageStartMs));
    stage = next;
    stageStartMs = t;
    mcxWdtFeed();
  };

  // phase progression: WiFi -> NTP -> WS (armed once per transition)
  if (gPhase == PH_WIFI && WiFi.status() == WL_CONNECTED) {
    gPhase = PH_NTP;
    logf_("PHASE", "wifi up -> waiting for NTP");
  } else if (gPhase == PH_NTP && (gNtpOk || gNtpDead)) {
    gPhase = PH_WS;
    logf_("PHASE", "ntp ok -> websocket connecting");
  }

  wifiWatchdog(now);
  stageDone("ntp");
  ntpWatchdog(now);
  registerTick(now);
  stageDone("ws-watchdog");
  wsWatchdog(now);
  stageDone("ws-loop");
  webSocket.loop();
  stageDone("challenge");
  challengeTick();
  stageDone("pow");
  powTick();
  stageDone("mining");
  miningTick(now);
  stageDone("ping");
  pingTick(now);
  stageDone("balance");
  balanceTick(now);
  stageDone("heap");
  heapWatchdog(now);
  stageDone("done");
  (void)loopStartMs;
  delay(2);
}
