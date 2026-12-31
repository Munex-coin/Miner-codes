#!/usr/bin/env python3

"""
for any one reading this, do install: cryptography, websockets, argon2-cffi
"""
import sys, os
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

# WIN-CRASH-VISIBLE-1: a double-clicked miner must never vanish without
# showing why. Keep the error log beside this script (not in whatever
# working directory Windows chose) and pause on fatal errors when a
# real console is attached.
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_ERROR_LOG = os.path.join(_SCRIPT_DIR, "miner_error.log")
_INSTALL_CMD = (
    "py -m pip install websockets==17.4 cryptography==50.0.2 "
    "argon2-cffi==25.1.0 eth-account==0.14.0 eth-utils==6.0.0 "
    "pycryptodome==3.24.1"
    if os.name == "nt" else
    "python3 -m pip install websockets==17.4 cryptography==50.0.2 "
    "argon2-cffi==25.1.0 eth-account==0.14.0 eth-utils==6.0.0 "
    "pycryptodome==3.24.1"
)

def _pause_before_close():
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            input("\nPress Enter to close...")
    except Exception:
        pass

def _report_fatal(exc, context="startup"):
    import traceback
    from datetime import datetime as _dt
    detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    print(f"\n[FATAL] PC Miner stopped during {context}: {type(exc).__name__}: {exc}", flush=True)
    print(detail, flush=True)
    try:
        with open(_ERROR_LOG, "a", encoding="utf-8") as _f:
            _f.write(f"\n=== {_dt.now().isoformat(timespec='seconds')} {context} ===\n")
            _f.write(f"python: {sys.executable} {sys.version.split()[0]}\n")
            _f.write(f"script: {os.path.abspath(__file__)}\n")
            _f.write(f"cwd: {os.getcwd()}\n")
            _f.write(detail)
        print(f"Error saved to: {_ERROR_LOG}", flush=True)
    except Exception as log_exc:
        print(f"Could not write {_ERROR_LOG}: {log_exc}", flush=True)
        print("Move the miner folder somewhere writable (for example Downloads or Documents), not Program Files.", flush=True)
    _pause_before_close()

try:
    import re, time, json, base64, hashlib, secrets, random, asyncio, argparse, socket, heapq
    from datetime import datetime
    from collections import deque
    from typing import Any, List, Optional, Tuple
    import websockets
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import threading
except ModuleNotFoundError as _dep_exc:
    print(f"\n[FATAL] Missing Python package: {_dep_exc.name}", flush=True)
    print("Install the miner packages with this exact command, then run the miner again:", flush=True)
    print(f"  {_INSTALL_CMD}", flush=True)
    _report_fatal(_dep_exc, "dependency import")
    raise SystemExit(1)
except BaseException as _import_exc:
    _report_fatal(_import_exc, "startup import")
    raise SystemExit(1)
try:
    from pqc_crypto import pqc_keygen, pqc_sign, pqc_verify, PQC_PUB_SIZE, PQC_PRIV_SIZE, PQC_SIG_SIZE
    PQC_AVAILABLE = True
except ImportError:
    PQC_AVAILABLE = False
_passphrase_cache = None

def _ws_is_open(ws) -> bool:
    # R51-WSOPEN-1: websockets >= 14 removed ClientConnection.open
    # (the venv has websockets 17.4, which exposes only .state).
    # The old `self.ws.open` raises AttributeError and kills run()
    # the moment a recovery reconnect sets _recovery_done (smoke
    # run 2: both B miners died that way). Prefer the .state enum
    # (name == "OPEN"); fall back to the legacy .open attribute.
    if ws is None:
        return False
    _st = getattr(ws, "state", None)
    if _st is not None:
        return getattr(_st, "name", "") == "OPEN"
    return bool(getattr(ws, "open", False))


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    try:
        from argon2.low_level import hash_secret_raw, Type
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            f"Missing Python package: {exc.name}. Install with: {_INSTALL_CMD}"
        ) from exc
    return hash_secret_raw(secret=passphrase.encode("utf-8"), salt=salt,
                           time_cost=3, memory_cost=65536, parallelism=4,
                           hash_len=32, type=Type.ID)

def encrypt_secret(plaintext: str, passphrase: str) -> dict:
    salt = secrets.token_bytes(16)
    key = _derive_key(passphrase, salt)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return {"salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ct).decode()}

def decrypt_secret(enc: dict, passphrase: str) -> str:
    salt = base64.b64decode(enc["salt"])
    nonce = base64.b64decode(enc["nonce"])
    ct = base64.b64decode(enc["ct"])
    key = _derive_key(passphrase, salt)
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")

def _get_passphrase(confirm=False):
    global _passphrase_cache
    if not confirm and _passphrase_cache is not None:
        return _passphrase_cache
    # HEADLESS-PASS-1: allow non-interactive startup (service/CI) without
    # weakening the prompt path. The value is never logged.
    env_pw = os.environ.get("MCX_MINER_PASSPHRASE") or os.environ.get("MCX_PASSPHRASE")
    if env_pw:
        _passphrase_cache = env_pw
        return env_pw
    import getpass
    p = getpass.getpass("  Passphrase: ")
    if confirm:
        p2 = getpass.getpass("  Confirm passphrase: ")
        if p != p2:
            print(f"{RED}  Passphrases don't match{RST}")
            return None
    _passphrase_cache = p
    return p
def _encrypt_settings_keys(settings: dict, passphrase: str) -> dict:
    out = dict(settings)
    for field in ("privkey",):
        val = out.get(field, "")
        if val and not isinstance(val, dict):
            out[field] = encrypt_secret(val, passphrase)
    raw_keys = out.get("maze_keys", [])
    enc_keys = []
    for k in raw_keys:
        priv = k.get("priv", "") if isinstance(k, dict) else ""
        pub = k.get("pub", "") if isinstance(k, dict) else ""
        if priv:
            enc_keys.append({"priv": encrypt_secret(priv, passphrase), "pub": pub})
        else:
            enc_keys.append(k)
    out["maze_keys"] = enc_keys
    pqc_priv = out.get("pqc_priv", "")
    if pqc_priv and not isinstance(pqc_priv, dict):
        out["pqc_priv"] = encrypt_secret(pqc_priv, passphrase)
    out["_encrypted"] = True
    return out

def _decrypt_settings_keys(settings: dict, passphrase: str) -> dict:
    out = dict(settings)
    if not out.get("_encrypted"):
        return out
    try:
        for field in ("privkey",):
            val = out.get(field, "")
            if isinstance(val, dict) and "ct" in val:
                out[field] = decrypt_secret(val, passphrase)
        raw_keys = out.get("maze_keys", [])
        dec_keys = []
        for k in raw_keys:
            if isinstance(k, dict) and isinstance(k.get("priv"), dict) and "ct" in k["priv"]:
                dec_keys.append({"priv": decrypt_secret(k["priv"], passphrase), "pub": k.get("pub", "")})
            else:
                dec_keys.append(k)
        out["maze_keys"] = dec_keys
        pqc_priv = out.get("pqc_priv", "")
        if isinstance(pqc_priv, dict) and "ct" in pqc_priv:
            out["pqc_priv"] = decrypt_secret(pqc_priv, passphrase)
    except Exception:
        print(f"{RED}  Wrong passphrase or corrupted keys{RST}")
        return None
    return out

RST = "\033[0m"
BLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GRN = "\033[32m"
YLW = "\033[33m"
BLU = "\033[34m"
MAG = "\033[35m"
CYN = "\033[36m"
WHT = "\033[37m"
BG_R = "\033[41m"
BG_G = "\033[42m"
BG_B = "\033[44m"
BG_M = "\033[45m"
BG_Y = "\033[43m"

def _c(col, txt):
    return f"{col}{txt}{RST}"

BANNER = f"""{_c(MAG, '  ███╗   ███╗██╗   ██╗███╗   ██╗███████╗██╗  ██╗')}{_c(CYN, '     ███╗   ███╗██╗███╗   ██╗███████╗██████╗ ')}
{_c(MAG, '  ████╗ ████║██║   ██║████╗  ██║██╔════╝╚██╗██╔╝')}{_c(CYN, '     ████╗ ████║██║████╗  ██║██╔════╝██╔══██╗')}
{_c(MAG, '  ██╔████╔██║██║   ██║██╔██╗ ██║█████╗   ╚███╔╝ ')}{_c(CYN, '     ██╔████╔██║██║██╔██╗ ██║█████╗  ██████╔╝')}
{_c(MAG, '  ██║╚██╔╝██║██║   ██║██║╚██╗██║██╔══╝   ██╔██╗ ')}{_c(CYN, '     ██║╚██╔╝██║██║██║╚██╗██║██╔══╝  ██╔══██╗')}
{_c(MAG, '  ██║ ╚═╝ ██║╚██████╔╝██║ ╚████║███████╗██╔╝ ██╗')}{_c(CYN, '     ██║ ╚═╝ ██║██║██║ ╚████║███████╗██║  ██║')}
{_c(MAG, '  ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝')}{_c(CYN, '     ╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝')}
{_c(GRN, '  ───  PC Miner · PoG MOVEV1 · PQC ML-DSA-65  ───')}
{_c(DIM, '  Official release — exact-ghost lookahead + A* + D3QN · signed nonce moves')}
"""

def _ts():
    return datetime.now().strftime(f"{DIM}%H:%M:%S{RST}")

def safe_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError):
        return default

def _maze_from_wire(m, size):
    """R54 (SPARSE-WIRE-1): accept a maze as a dense 3D list (old wire)
    or a sparse {"open": [[x, y, z], ...], "size": N} dict (new wire).
    Returns a dense 3D list (True = wall, False = open), identical
    either way. The sparse form lists the OPEN cells (the minority -
    the maze is ~65% walls, so a walls list would be bigger than dense).
    """
    if isinstance(m, dict) and isinstance(m.get("open"), list):
        n = safe_int(m.get("size") or size, 0)
        dense = [[[True] * n for _ in range(n)] for _ in range(n)]
        for c in m["open"]:
            try:
                x, y, z = int(c[0]), int(c[1]), int(c[2])
            except (TypeError, ValueError, IndexError):
                continue
            if 0 <= x < n and 0 <= y < n and 0 <= z < n:
                dense[z][y][x] = False
        return dense
    return m

def log(msg, state="info", tag="sys0"):
    if tag.startswith("net"):
        bg = BG_B
    elif tag.startswith("cpu"):
        bg = BG_Y
    elif tag.startswith("pog"):
        bg = BG_M
    else:
        bg = BG_G
    fg = {"success": GRN, "info": BLU, "error": RED, "warning": YLW}.get(state, WHT)
    print(f"{_ts()} {BLD}{bg} {tag} {RST}{fg}{msg.strip()}{RST}", flush=True)

def format_m_rate(rate):
    rate = max(0.0, float(rate or 0))
    if rate >= 1_000_000_000_000:
        return f"{rate/1_000_000_000_000:.2f} TM/s"
    if rate >= 1_000_000_000:
        return f"{rate/1_000_000_000:.2f} GM/s"
    if rate >= 1_000_000:
        return f"{rate/1_000_000:.2f} MM/s"
    if rate >= 1_000:
        return f"{rate/1_000:.2f} kM/s"
    return f"{rate:.0f} M/s"

def move_log(miner_id, accepted, total, pos, movenonce, computetime, ping, balance, share_type="accept", method="", m_rate=0):
    tag = miner_id[-8:]
    if share_type == "accept":
        fg, bg, sym = GRN, BG_G, "accepted"
    elif share_type == "wall":
        fg, bg, sym = YLW, BG_Y, "wall hit"
    elif share_type == "goal":
        fg, bg, sym = CYN, BG_G, " goal!  "
    elif share_type == "ghost":
        fg, bg, sym = RED, BG_R, " ghost! "
    else:
        fg, bg, sym = RED, BG_R, "rejected"

    # R54 (PRINT-ALL-1): print every accepted move. The R50 throttle
    # (1st + every 50th) hid the miner's real pace - the log showed a
    # few accepted lines while the miner made 211 moves in 5 min, so
    # it looked slow when it was not. Xaver asked for all shares
    # printed; the log is verbose by design now.

    pos_str = f"({pos[0]}, {pos[1]}, {pos[2]})" if pos else "(0, 0, 0)"
    sr = (accepted / total * 100) if total > 0 else 0
    bal_str = f"{balance/1_000_000:,.1f} MCX | {format_m_rate(m_rate)}"
    pace_str = f"{computetime:.1f}s ∙ {ping:.0f}ms"

    print(f"{_ts()}  {BLD}{bg} {tag} {RST}  {fg}{BLD}{sym:<8}{RST}  {accepted:>2}/{total:<2} {_c(YLW, f'({sr:.0f}%)')}  {_c(WHT+BLD, f'{pos_str:<12}')}  {_c(CYN, f'nonce:{movenonce:<4}')}  {_c(DIM, pace_str):<16}  {_c(BLU+BLD, bal_str)}", flush=True)

def format_5min_status_box(miner_id, uptime_sec, blocks_mined, mcx_earned_subs, balance_subs, goals_reached, moves_acc, moves_att, walls_solved, maze_size, growthcount, diff, block_id, ping_ms, m_rate=0):
    hrs = int(uptime_sec // 3600)
    mins = int((uptime_sec % 3600) // 60)
    secs = int(uptime_sec % 60)
    uptime_str = f"{hrs}h {mins:02d}m {secs:02d}s"

    sr = (moves_acc / moves_att * 100) if moves_att > 0 else 100.0
    earned_mcx = mcx_earned_subs / 1_000_000
    bal_mcx = balance_subs / 1_000_000

    def pad_line(label, val_str, total_width=63):
        raw_len = len(label) + len(val_str)
        spaces = max(1, total_width - raw_len)
        return f"{label}{' ' * spaces}{val_str}"

    l1 = pad_line("  ● Miner ID:", miner_id)
    l2 = pad_line("  ● Active Uptime:", f"{uptime_str} (Session active)")
    l3 = pad_line("  ● Blocks Mined:", f"{blocks_mined} blocks won")
    l4 = pad_line("  ● MCX Earned:", f"+{earned_mcx:,.6f} MCX ({mcx_earned_subs:,} subs)")
    l5 = pad_line("  ● Current Balance:", f"{bal_mcx:,.6f} MCX | {format_m_rate(m_rate)}")
    l6 = pad_line("  ● Mazes Completed:", f"{goals_reached} goals reached")
    l7 = pad_line("  ● Move Shares:", f"{moves_acc:,}/{moves_att:,} ({sr:.1f}% efficiency)")
    l8 = pad_line("  ● PoW Wall Solves:", f"{walls_solved} solutions verified")
    l9 = pad_line("  ● Current State:", f"{maze_size}x{maze_size}x{maze_size} (gc={growthcount}) | Diff: {diff:.1f} | #{block_id}")

    return f"""
{_c(CYN+BLD, '  ╔═════════════════════════════════════════════════════════════════╗')}
{_c(CYN+BLD, '  ║')}            {_c(BG_M+BLD+WHT, ' ★ MCX MINER 5-MINUTE STATUS REPORT ★ ')}            {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ╠═════════════════════════════════════════════════════════════════╣')}
{_c(CYN+BLD, '  ║')} {_c(WHT+BLD, l1)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(CYN+BLD, l2)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(GRN+BLD, l3)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(GRN+BLD, l4)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(YLW+BLD, l5)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(MAG+BLD, l6)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(WHT+BLD, l7)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(WHT, l8)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ║')} {_c(DIM, l9)} {_c(CYN+BLD, '║')}
{_c(CYN+BLD, '  ╚═════════════════════════════════════════════════════════════════╝')}
"""

def status_report(miner_id, uptime, steps, accepted, total, balance, size, ghost, m_rate=0):
    tag = miner_id[-8:]
    sr = (accepted / total * 100) if total > 0 else 0
    mins = int(uptime // 60)
    secs = int(uptime % 60)
    g_pos = f"({ghost[0]},{ghost[1]},{ghost[2]})" if ghost else "none"
    _up = f"{mins}m {secs}s"
    _sz = f"{size}\u00b3"
    _bal = f"{balance/1_000_000:.1f} MCX | {format_m_rate(m_rate)}"
    print(f"{_ts()} {BLD}{BG_B} {tag} {RST}{BLD} STATUS{RST}"
          f" \u2219 {_c(CYN, _up)} uptime"
          f" \u2219 {steps} steps"
          f" \u2219 {accepted}/{total} ({sr:.0f}%)"
          f" \u2219 {_c(MAG, _sz)}"
          f" \u2219 ghost:{_c(RED, g_pos)}"
          f" \u2219 {_c(BLU, _bal)}",
          flush=True)

def title(t):
    if os.name == 'nt':
        os.system('title ' + t)
    else:
        try:
            print('\33]0;' + t + '\a', end='')
            sys.stdout.flush()
        except Exception:
            pass

SETTINGS_FILE = os.path.join(_SCRIPT_DIR, "miner_settings.json")
MINER_PEERS_FILE = os.path.join(_SCRIPT_DIR, "miner_peers.json")
PEER_FAILURE_LIMIT = 5
PEER_CACHE_MAX = 200

DEFAULT_SETTINGS = {
    "wallet": "",
    "privkey": "",
    "maze_keys": [],
    "pqc_pub": "",
    "pqc_priv": "",
    "model_format": "json",
    "node_url": "",
    "node_mode": "",
    "bootstrap_nodes": [
        "ws://62.83.173.198:8080/ws",
    ],
    "fallback_node": "ws://62.83.173.198:8080/ws",
    "ws_path": "/ws",
    "ws_port": 8080,
    "move_timeout": 15.0,
    "heartbeat_interval": 5,
    "max_reconnect": 5,
    "state_sync_cooldown": 2.0,
    "pow_difficulty": 16,
    "balance_fetch_interval": 30,
    "idle_timeout": 600,
    "chain_id": 6621,
    "stuck_threshold": 12,
    "core_suffix": "genius",
    "cpu_percent": 50,
}

# Seed fallback: every miner connects here by default. Users can type
# another node IP/host at the startup prompt, pass --node, or edit
# node_list.py (same folder as this file) to add fallback nodes.
SEED_NODE_IP = "62.83.173.198"
FALLBACK_NODE = "ws://62.83.173.198:8080/ws"
# Typing r at the startup prompt asks this registry for the best online
# node; the seed above stays the fallback when it cannot be reached.
REGISTRY_URL = "https://munex-registry.munex.workers.dev/nodes"
REGISTRY_FETCH_TIMEOUT = 15.0
REGISTRY_FETCH_ATTEMPTS = 2
REGISTRY_PROBE_TIMEOUT = 3.0
REGISTRY_PROBE_LIMIT = 12
# Load balancing: a node at/above this many miners is "full"; new miners
# prefer any other miner-ready node. If every node is full (or the
# registry is unreachable) the least-loaded/seed fallback is used --
# never no node. Existing miners are not moved.
NODE_MINER_CAP = 40
# REROUTE-1: mid-session load reroute (registry/auto mode only; an
# explicit d / typed node / --node is pinned and never moved). The
# registry heartbeat lags ~5 min, so check no faster than that. Move
# only when the current node is at/over cap on REROUTE_OVER_CHECKS
# consecutive checks AND another miner-ready node within
# REROUTE_TIP_WINDOW blocks of the tip has at most
# REROUTE_TARGET_MAX_MINERS miners (hysteresis margin under cap, so
# miners do not flap between two near-full nodes), at most once per
# REROUTE_COOLDOWN_S. No eligible target = stay put, never stall.
REROUTE_CHECK_INTERVAL_S = 300.0
REROUTE_TARGET_MAX_MINERS = 30
REROUTE_OVER_CHECKS = 2
REROUTE_COOLDOWN_S = 1800.0
REROUTE_TIP_WINDOW = 20
REROUTE_FETCH_TIMEOUT_S = 6.0
WS_PATH = "/ws"
WS_DEFAULT_PORT = 8080

DIR_NAMES = ["east", "west", "north", "south", "up", "down"]
DIR_OFFSETS = [(1,0,0), (-1,0,0), (0,1,0), (0,-1,0), (0,0,1), (0,0,-1)]
DIR_OFFSET_TO_IDX = {off: i for i, off in enumerate(DIR_OFFSETS)}

# R24: 15 s was shorter than a single size-16 catch maze
# generation (measured ~17 s), so every catch timed out.
# 30 s covers one catch; the ACK-before-maze restructure
# (which removes the generation from the ACK path) is
# deferred to avoid risking maze-state consistency.
MOVE_TIMEOUT = 30.0
# R35 M5: re-send get_maze_state every SYNC_RESEND_INTERVAL while
# a state-sync reply is outstanding (see _request_state_sync_wait).
# 5 s is far above the normal sub-second reply latency and 6x below
# the dead 30 s wait; at most 5 extra requests per wait, far below
# the node's 60/60 s per-miner WS budget for non-exempt messages.
SYNC_RESEND_INTERVAL = 5.0
# R49-SYNC-RECOVERY: consecutive state-sync timeouts (each a full
# MOVE_TIMEOUT wait with re-sends) before the miner stops
# re-requesting on a presumably-dead channel and forces a fresh
# reconnect + re-register (see _request_state_sync_wait /
# _force_sync_recovery). One timeout is not proof of a dead
# channel (a frozen node loop stalls every reply, R48 F1: 185 s),
# but two consecutive 30 s waits with no reply at all is ~60 s
# of sync silence across 10 re-sends. The live R48 run recovered
# only via the 3-move-timeout path (~180 s+) or a socket close,
# and a trickle of accepted moves resets that counter, so the
# stall could persist indefinitely. 2 keeps the bound tight
# without firing on one slow node.
SYNC_MAX_CONSECUTIVE_TIMEOUTS = 2
# R30: a move that lands on the goal is a catch; the node then generates
# a brand-new maze (cold, 16 s at size 15, 54-72 s at 19, ~120 s at 22)
# before it can ack, so the 30 s MOVE_TIMEOUT fires on every catch at
# size >=17 (R24 raised it 15->30 s, which only covered size 16). The
# miner knows a move is a catch before sending it (next_pos == goal),
# so it waits longer for that ack only. 240 s covers the measured cold
# generation up to size ~22. Non-catch moves keep 30 s.
CATCH_MOVE_TIMEOUT = 240.0
# POLISH-3: uptime_ping every 5 s was 86% of a miner's
# non-exempt traffic (12/min of ~14/min) though the node's
# cleanup window is 60 s. 25 s still pings 2+ times per window.
HEARTBEAT_INTERVAL = 25
MAX_RECONNECT = 5
STATE_SYNC_COOLDOWN = 2.0
POW_DIFFICULTY = 16
BALANCE_FETCH_INTERVAL = 30
IDLE_TIMEOUT = 600
# TESTNET chain (6621). The node verifies move signatures against its own
# CHAIN_ID, so a miner signing with 6620 (mainnet) gets "[SIG FAIL]" on
# the testnet and can never mine. Override with MCX_CHAIN_ID=6620 only
# when pointing at a mainnet (6620) node.
CHAIN_ID = int(os.environ.get("MCX_CHAIN_ID", "6621"))
STUCK_THRESHOLD = 12
# MINER-PACE-1: adaptive move pacing. The node's mining WS path allows 1200
# requests / 60 s per miner (maze_move + wall_hit_solve share the budget);
# an unpaced loop sends at RTT speed and trips it, and each 429 lands in the
# generic rejection branch and triggers a resync storm that burns MORE
# budget. Pace every maze_move with a delay that adapts to game urgency
# (goal/ghost closeness), to the real per-iteration request cost (a wall hit
# costs ~2 requests: move + solve), and to observed rejections (AIMD
# backoff), plus a rolling client-side budget guard with margin under the
# server limit. Rejected moves count: they consumed a send (window) and bump
# the backoff (mild for gameplay rejects, double for 429s).
PACE_BASE_DELAY = 0.07
PACE_MIN_DELAY = 0.045
PACE_MAX_DELAY = 0.6
PACE_BUDGET = 1050
PACE_WINDOW_S = 60.0
PACE_BACKOFF_MAX = 8.0
PACE_TARGET_RPS = 17.0
PACE_WALL_WINDOW = 20

def canonical_json_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")

_SIGN_KEY_CACHE = {}
def sign_bytes(priv_hex, message):
    ec_key = _SIGN_KEY_CACHE.get(priv_hex)
    if ec_key is None:
        ec_key = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())
        if len(_SIGN_KEY_CACHE) < 8:
            _SIGN_KEY_CACHE[priv_hex] = ec_key
    sig = ec_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig)
    # MOVE-SIG-LOW-S: the node rejects high-s signatures (BIP-62) on every
    # path (moves, blocks, registration) — normalize here so ~50% of
    # signatures are not DOA. Same normalization as sign_message below and
    # the node's own sign_bytes.
    SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    if s > SECP256K1_N // 2:
        s = SECP256K1_N - s
    return f"{r:064x}{s:064x}"

def sign_message(priv_hex, msg):
    priv_key = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())
    sig = priv_key.sign(msg.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig)
    SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    if s > SECP256K1_N // 2:
        s = SECP256K1_N - s
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()

def pubkey_from_priv(priv_hex):
    priv_key = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())
    pub = priv_key.public_key()
    x = pub.public_numbers().x.to_bytes(32, "big")
    y = pub.public_numbers().y.to_bytes(32, "big")
    return (b"\x04" + x + y).hex()

def _keccak256(data: bytes) -> bytes:
    """Keccak-256 (Ethereum-style), NOT SHA3-256."""
    try:
        from eth_utils import keccak as eth_keccak
        return eth_keccak(data)
    except ImportError:
        pass
    try:
        from Crypto.Hash import keccak as _k
        h = _k.new(digest_bits=256)
        h.update(data)
        return h.digest()
    except ImportError:
        raise ImportError("Install eth_utils or pycryptodome for Keccak-256")

# MUT-13800: frozen epoch maze. Node sends additive mut_* ack fields from
# activation height 13800 (epoch = 16 accepted moves, entropy = block hash
# at height-2). Miner rebuilds the exact frozen maze from its drawn base
# maze; absent fields (pre-activation / old node) = base maze + V1 signing.
MUT_P_OPEN_PPM = 20000
MUT_P_CLOSE_PPM = 36000
_MUT_DIRS = ((1,0,0),(-1,0,0),(0,1,0),(0,-1,0),(0,0,1),(0,0,-1))

def _mut_local_keeps_connected(wall, size, x, y, z):
    nbrs = [(x+dx, y+dy, z+dz) for dx, dy, dz in _MUT_DIRS
            if 0 <= x+dx < size and 0 <= y+dy < size and 0 <= z+dz < size
            and not wall[z+dz][y+dy][x+dx]]
    if len(nbrs) <= 1:
        return True
    seen = {nbrs[0]}
    q = [(nbrs[0], 0)]
    while q:
        (cx, cy, cz), d = q.pop(0)
        if d >= 2:
            continue
        for dx, dy, dz in _MUT_DIRS:
            n = (cx+dx, cy+dy, cz+dz)
            if n == (x, y, z) or n in seen:
                continue
            if 0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size \
                    and not wall[n[2]][n[1]][n[0]]:
                seen.add(n)
                q.append((n, d+1))
    return all(n in seen for n in nbrs)

def _mut_frozen_maze(base_flat, size, maze_seed, entropy_hash, epoch,
                     growthcount, protected_z, start_pos, goal_pos=None,
                     current_pos=None):
    """base_flat: bytes len size**3, idx=(z*size+y)*size+x, 1=wall.
    Returns dense maze[z][y][x] of bool, per frozen MCXMUTV1 formula.
    MUT-GOAL-1: goal is the row goal at epoch creation (mut_goal,
    goal-flee moves it; corner only as old-node fallback) and
    start/goal are forced open, exact Rust node parity. The old
    corner-goal BFS guard kept closures the Rust node reverted
    (and vice versa), so the miner planned in a different frozen
    maze and could be fully trapped / goal-unreachable while the
    node maze was solvable. current_pos escape: if the miner's
    current cell cannot reach the goal in the frozen maze, revert
    all closures (openings-only) so recovery can never loop on a
    trapped map; wall-hit learning covers any node-side closure."""
    seed64 = int.from_bytes(_keccak256(
        b"MCXMUTV1" + bytes(maze_seed) + bytes(entropy_hash)
        + int(epoch).to_bytes(8, "big")
        + int(growthcount).to_bytes(8, "big")
        + int(protected_z).to_bytes(4, "big"))[:8], "big")
    x = seed64 or 0x9e3779b97f4a7c15
    wall = [[[bool(base_flat[(z*size+y)*size+xx]) for xx in range(size)]
             for y in range(size)] for z in range(size)]
    goal = tuple(goal_pos) if goal_pos else (size-1, size-1, size-1)
    start = tuple(start_pos)
    wall[start[2]][start[1]][start[0]] = False
    wall[goal[2]][goal[1]][goal[0]] = False
    closures = []
    for z in range(size):
        for y in range(size):
            for xx in range(size):
                if z == protected_z or (xx, y, z) == start or (xx, y, z) == goal:
                    continue
                x ^= x >> 12
                x ^= (x << 25) & 0xFFFFFFFFFFFFFFFF
                x ^= x >> 27
                rand = ((x * 2685821657736338717) & 0xFFFFFFFFFFFFFFFF) % 1000000
                if wall[z][y][xx]:
                    if rand < MUT_P_OPEN_PPM:
                        wall[z][y][xx] = False
                elif rand < MUT_P_CLOSE_PPM and \
                        _mut_local_keeps_connected(wall, size, xx, y, z):
                    wall[z][y][xx] = True
                    closures.append((xx, y, z))
    def _reach(src):
        if wall[src[2]][src[1]][src[0]]:
            return False
        seen = {src}
        q = [src]
        while q:
            cx, cy, cz = q.pop(0)
            if (cx, cy, cz) == goal:
                return True
            for dx, dy, dz in _MUT_DIRS:
                n = (cx+dx, cy+dy, cz+dz)
                if n not in seen and 0 <= n[0] < size and 0 <= n[1] < size \
                        and 0 <= n[2] < size and not wall[n[2]][n[1]][n[0]]:
                    seen.add(n)
                    q.append(n)
        return goal in seen
    if not _reach(start) or (current_pos and not _reach(tuple(current_pos))):
        for xx, y, z in closures:
            wall[z][y][xx] = False
    return wall

def _mut_fields(src):
    """Extract mut_* fields from a message dict (top level or state)."""
    if not isinstance(src, dict):
        return None
    for d in (src, src.get("state") if isinstance(src.get("state"), dict) else None):
        if d and d.get("mut_epoch") is not None and d.get("mut_entropy_hash"):
            try:
                eh = str(d["mut_entropy_hash"])
                if eh.startswith(("0x", "0X")):
                    eh = eh[2:]
                sp = d.get("mut_start_pos")
                gp = d.get("mut_goal")
                return {
                    "epoch": int(d["mut_epoch"]),
                    "entropy_height": int(d.get("mut_entropy_height") or 0),
                    "entropy_hash": bytes.fromhex(eh),
                    "protected_z": int(d.get("mut_protected_z") or 0),
                    "start_pos": tuple(int(v) for v in sp) if sp else None,
                    "goal_pos": tuple(int(v) for v in gp) if gp else None,
                }
            except Exception:
                return None
    return None

# ---------------------------------------------------------------------------
# R63: verbatim port of the node maze generation.
# See _local_gen_dense below. Bit-identical output (same seed/size/
# density/turb => same maze, same maze_root).
# ---------------------------------------------------------------------------
MIN_MAZE_SIZE = 5
# Placeholder only: Maze3DGenerator.generate() (never called by
# _generate_maze_pure) uses it as a default argument.
WALL_DENSITY_3D = 0.5

class ConsensusRng:
    """Deterministic hash-based random stream for consensus. Never use Python random."""
    def __init__(self, seed: bytes):
        self.seed = seed
        self.counter = 0

    def bytes(self, length: int) -> bytes:
        output = bytearray()
        while len(output) < length:
            output.extend(_keccak256(
                b"MCXPOGRNGV1"
                + self.seed
                + self.counter.to_bytes(8, "big")
            ))
            self.counter += 1
        return bytes(output[:length])

    def randbelow(self, upper: int) -> int:
        if upper <= 0:
            raise ValueError("upper must be positive")
        limit = (1 << 256) - ((1 << 256) % upper)
        while True:
            value = int.from_bytes(self.bytes(32), "big")
            if value < limit:
                return value % upper


def _valid_maze_size(v):
    """MAZE-MIN-1 (MCX80): single maze-dimension invariant — an int never
    below MIN_MAZE_SIZE (5 = 5x5x5 = 125 cells). Returns the int, or None
    for anything else (non-ints, bools, non-integral floats, undersized).
    Callers reject (verify) or skip/quarantine (apply/load); nobody
    clamps-and-continues a consensus input."""
    try:
        if isinstance(v, bool):
            return None
        n = int(v)
        if isinstance(v, float) and float(n) != float(v):
            return None
    except (TypeError, ValueError, OverflowError):
        return None
    if n < MIN_MAZE_SIZE:
        return None
    return n


class SparseMaze:
    """Sparse maze representation — stores only wall coordinates as a set.
    Supports the same maze[z][y][x] indexing as dense lists."""
    __slots__ = ('walls', 'size')
    def __init__(self, walls: set, size: int):
        self.walls = walls
        self.size = size
    def __getitem__(self, z):
        return _SparseZRow(self.walls, self.size, z)
    def __len__(self):
        return self.size


def dense_to_sparse(maze) -> SparseMaze:
    """Convert dense 3D maze to SparseMaze."""
    size = len(maze)
    walls = set()
    for z in range(size):
        for y in range(size):
            for x in range(size):
                if maze[z][y][x]:
                    walls.add((x, y, z))
    return SparseMaze(walls, size)


def sparse_to_dense(sparse: SparseMaze) -> list:
    """Convert SparseMaze back to dense 3D list."""
    size = sparse.size
    maze = [[[False] * size for _ in range(size)] for _ in range(size)]
    for x, y, z in sparse.walls:
        maze[z][y][x] = True
    return maze


def dense_to_open_list(maze) -> list:
    """R54 (SPARSE-WIRE-1): compact wire form of a dense maze - the open
    cells as [x, y, z] triples. The maze is ~65% walls, so a walls list
    is BIGGER than the dense array (measured: sparse-walls JSON is
    13-23% larger than dense); the open cells are the minority (~35%)
    and about half the dense JSON size. The miner rebuilds the identical
    dense maze from this list (all walls, then clear the open cells).
    """
    size = len(maze)
    return [[x, y, z] for z in range(size) for y in range(size) for x in range(size)
            if not maze[z][y][x]]


class Maze3DGenerator:
    @staticmethod
    def generate(seed: str, size: int, density: float = WALL_DENSITY_3D) -> List[List[List[bool]]]:
        attempts = 0
        while attempts < 20:
            rng = random.Random(seed + str(attempts))
            maze = [[[True] * size for _ in range(size)] for _ in range(size)]

            def carve(x0, y0, z0, x1, y1, z1):
                width, depth, height = x1 - x0, y1 - y0, z1 - z0
                if min(width, depth, height) <= 2:
                    for z in range(z0, z1):
                        for y in range(y0, y1):
                            for x in range(x0, x1):
                                maze[z][y][x] = False
                    return
                axis = max(range(3), key=lambda idx: (x1, y1, z1)[idx] - (x0, y0, z0)[idx])
                bounds = [(x0, x1), (y0, y1), (z0, z1)]
                low, high = bounds[axis]
                split = rng.randrange(low + 1, high - 1)
                bounds_a = [list(b) for b in bounds]
                bounds_b = [list(b) for b in bounds]
                bounds_a[axis][1] = split
                bounds_b[axis][0] = split + 1
                carve(*[v for pair in bounds_a for v in pair])
                carve(*[v for pair in bounds_b for v in pair])
                passage = [rng.randrange(start, end) for start, end in bounds]
                passage[axis] = split
                maze[passage[2]][passage[1]][passage[0]] = False
                adj = passage.copy()
                adj[axis] += 1
                maze[adj[2]][adj[1]][adj[0]] = False

            carve(0, 0, 0, size, size, size)

            maze[0][0][0] = False
            maze[size - 1][size - 1][size - 1] = False

            if Maze3DGenerator.is_connected(maze, (0,0,0), (size-1,size-1,size-1)):
                extra = int(size * size * size * 0.03)
                for _ in range(extra):
                    x = rng.randrange(0, size)
                    y = rng.randrange(0, size)
                    z = rng.randrange(0, size)
                    if (x, y, z) in [(0, 0, 0), (size-1, size-1, size-1)]:
                        continue
                    if not maze[z][y][x]:
                        maze[z][y][x] = True
                        if not Maze3DGenerator.is_connected(maze, (0,0,0), (size-1,size-1,size-1)):
                            maze[z][y][x] = False
                return maze
            attempts += 1

        return [[[False] * size for _ in range(size)] for _ in range(size)]

    @staticmethod
    def is_connected(maze,
                      start: Tuple[int, int, int],
                      goal: Tuple[int, int, int],
                      total_open=None) -> bool:
        if isinstance(maze, SparseMaze):
            size = maze.size
            walls = maze.walls
            is_wall = lambda x, y, z: (x, y, z) in walls
        else:
            size = len(maze)
            is_wall = lambda x, y, z: maze[z][y][x]
        visited = {start}
        queue = deque([start])
        while queue:
            x, y, z = queue.popleft()
            for dx, dy, dz in DIRS_3D.values():
                nx, ny, nz = x + dx, y + dy, z + dz
                if (0 <= nx < size and 0 <= ny < size and 0 <= nz < size
                        and (nx, ny, nz) not in visited and not is_wall(nx, ny, nz)):
                    visited.add((nx, ny, nz))
                    queue.append((nx, ny, nz))
        # R35 (N2b): the caller may pass the open count
        # (maintained across the generation loops in
        # _generate_maze_pure) so a full O(N) recount is not
        # done per call. Default None keeps the old behaviour
        # for every other caller.
        if total_open is None:
            total_open = size * size * size - len(walls) if isinstance(maze, SparseMaze) else sum(1 for zz in range(size) for yy in range(size) for xx in range(size) if not maze[zz][yy][xx])
        return len(visited) == total_open

    @staticmethod
    def _wall_keeps_connected(maze, size, x, y, z):
        """R35 (N2): articulation test — does walling the open cell
        (x, y, z) keep the maze connected? Bit-identical to
        is_connected(maze, start, goal) AFTER the wall is placed,
        given the invariant that the maze was connected BEFORE the
        wall was placed. That invariant holds at every call site in
        _generate_maze_pure: the carve check (full is_connected) or
        the fully-open fallback establishes it, and each loop only
        keeps walls that preserve it (induction over attempts).
        The cell is never start or goal (both loops exclude them),
        so start and goal stay open.

        Adding a wall at c disconnects the open-cell graph IFF c is
        an articulation point of that graph. So: BFS from one open
        neighbour of c in the graph-without-c, stopping as soon as
        every other open neighbour of c is visited. In the common
        (still-connected) case that visits a handful of cells
        instead of all ~1,700-3,375. Fast path: a cell with exactly
        one open neighbour is a leaf — no path between two other
        open cells can pass through it — accept with no BFS. Fall
        back to the full is_connected check when the invariant
        cannot hold (0 open neighbours: an isolated open cell cannot
        occur in a connected maze whose start and goal are open and
        distinct, so this means the invariant already failed).
        No RNG is consumed, so the generation stream is untouched.
        """
        _nbrs = []
        for _dx, _dy, _dz in DIRS_3D.values():
            _nx, _ny, _nz = x + _dx, y + _dy, z + _dz
            if 0 <= _nx < size and 0 <= _ny < size and 0 <= _nz < size and not maze[_nz][_ny][_nx]:
                _nbrs.append((_nx, _ny, _nz))
        if not _nbrs:
            return Maze3DGenerator.is_connected(maze, (0, 0, 0), (size - 1, size - 1, size - 1))
        if len(_nbrs) == 1:
            return True
        _targets = set(_nbrs[1:])
        _visited = {_nbrs[0]}
        _queue = deque([_nbrs[0]])
        while _queue:
            _cx, _cy, _cz = _queue.popleft()
            for _dx, _dy, _dz in DIRS_3D.values():
                _nx, _ny, _nz = _cx + _dx, _cy + _dy, _cz + _dz
                if (0 <= _nx < size and 0 <= _ny < size and 0 <= _nz < size
                        and (_nx, _ny, _nz) not in _visited and not maze[_nz][_ny][_nx]):
                    _visited.add((_nx, _ny, _nz))
                    if (_nx, _ny, _nz) in _targets:
                        _targets.discard((_nx, _ny, _nz))
                        if not _targets:
                            return True
                    _queue.append((_nx, _ny, _nz))
        return False

    @staticmethod
    def open_cells(maze) -> List[Tuple[int, int, int]]:
        if isinstance(maze, SparseMaze):
            size = maze.size
            walls = maze.walls
            return [(x, y, z) for z in range(size) for y in range(size) for x in range(size)
                    if (x, y, z) not in walls]
        else:
            size = len(maze)
            return [(x, y, z) for z in range(size) for y in range(size) for x in range(size)
                    if not maze[z][y][x]]

    @staticmethod
    def bfs_distance(maze,
                     start: Tuple[int, int, int],
                     goal: Tuple[int, int, int]) -> Optional[int]:
        """Return shortest path length from start to goal, or None if unreachable."""
        if isinstance(maze, SparseMaze):
            size = maze.size
            walls = maze.walls
            is_wall = lambda x, y, z: (x, y, z) in walls
        else:
            size = len(maze)
            is_wall = lambda x, y, z: maze[z][y][x]
        if not (0 <= start[0] < size and 0 <= start[1] < size and 0 <= start[2] < size):
            return None
        if not (0 <= goal[0] < size and 0 <= goal[1] < size and 0 <= goal[2] < size):
            return None
        if is_wall(start[0], start[1], start[2]) or is_wall(goal[0], goal[1], goal[2]):
            return None
        visited = {start}
        queue = deque([(start, 0)])
        while queue:
            (x, y, z), dist = queue.popleft()
            if (x, y, z) == goal:
                return dist
            for dx, dy, dz in DIRS_3D.values():
                nx, ny, nz = x + dx, y + dy, z + dz
                if (0 <= nx < size and 0 <= ny < size and 0 <= nz < size
                        and (nx, ny, nz) not in visited and not is_wall(nx, ny, nz)):
                    visited.add((nx, ny, nz))
                    queue.append(((nx, ny, nz), dist + 1))
        return None


DIRS_3D = {
    "east":  (1, 0, 0),
    "west":  (-1, 0, 0),
    "north": (0, 1, 0),
    "south": (0, -1, 0),
    "up":    (0, 0, 1),
    "down":  (0, 0, -1),
}


_MAZE_BIT_MASKS = {}


def _maze_bit_masks(size):
    # R51-IMPORT-1: per-axis boundary masks for the bitset BFS below,
    # cached by size (they depend only on size). Bit i = cell
    # (x, y, z) with i = (z*size+y)*size+x; NOT_X0 has the bits whose
    # x > 0, etc. A shift that lands on a masked-out bit crossed a
    # maze boundary and is not a real neighbour move.
    got = _MAZE_BIT_MASKS.get(size)
    if got is not None:
        return got
    not_x0 = not_xmax = not_y0 = not_ymax = not_z0 = not_zmax = 0
    for z in range(size):
        for y in range(size):
            for x in range(size):
                b = 1 << ((z * size + y) * size + x)
                if x > 0:
                    not_x0 |= b
                if x < size - 1:
                    not_xmax |= b
                if y > 0:
                    not_y0 |= b
                if y < size - 1:
                    not_ymax |= b
                if z > 0:
                    not_z0 |= b
                if z < size - 1:
                    not_zmax |= b
    got = (not_x0, not_xmax, not_y0, not_ymax, not_z0, not_zmax)
    _MAZE_BIT_MASKS[size] = got
    return got


def _wall_keeps_connected_bits(open_wo_c, size, x, y, z, masks):
    # R51-IMPORT-1: the Maze3DGenerator._wall_keeps_connected
    # articulation predicate, evaluated by bitset BFS over an int
    # bitmask of open cells (candidate wall cell already cleared).
    # Bit-identical decision: this test consumes no RNG, so the
    # generation RNG stream is untouched; walling disconnects the
    # open graph iff the candidate cell is an articulation point,
    # iff its open neighbours fall in different components of the
    # graph without it. The old BFS returns True iff every other
    # open neighbour is reachable from the first; this BFS returns
    # True iff all open neighbours end up in one component (same
    # predicate), and False iff the frontier empties first (same
    # predicate). Returns None when the cell has no open neighbours:
    # the old code falls back to a full is_connected check there,
    # and the caller does the same (that case cannot occur in a
    # connected maze whose start and goal are open and distinct).
    c = (z * size + y) * size + x
    nbrs = []
    if x > 0 and (open_wo_c >> (c - 1)) & 1:
        nbrs.append(c - 1)
    if x < size - 1 and (open_wo_c >> (c + 1)) & 1:
        nbrs.append(c + 1)
    if y > 0 and (open_wo_c >> (c - size)) & 1:
        nbrs.append(c - size)
    if y < size - 1 and (open_wo_c >> (c + size)) & 1:
        nbrs.append(c + size)
    if z > 0 and (open_wo_c >> (c - size * size)) & 1:
        nbrs.append(c - size * size)
    if z < size - 1 and (open_wo_c >> (c + size * size)) & 1:
        nbrs.append(c + size * size)
    if not nbrs:
        return None
    if len(nbrs) == 1:
        return True
    targets = 0
    for n in nbrs[1:]:
        targets |= (1 << n)
    visited = 1 << nbrs[0]
    frontier = visited
    not_x0, not_xmax, not_y0, not_ymax, not_z0, not_zmax = masks
    sq = size * size
    while frontier:
        if visited & targets == targets:
            return True
        nxt = (((frontier << 1) & not_x0) | ((frontier >> 1) & not_xmax)
               | ((frontier << size) & not_y0) | ((frontier >> size) & not_ymax)
               | ((frontier << sq) & not_z0) | ((frontier >> sq) & not_zmax))
        nxt &= open_wo_c
        nxt &= ~visited
        visited |= nxt
        frontier = nxt
    return False


def _generate_maze_pure(seed_hex: str, size: int, density_ppm: int, turb_ppm: int) -> SparseMaze:
    """R31 (F11): the pure maze-generation body of
    PoSWConsensus._generate_deterministic_maze, extracted verbatim
    (bit-identical). No self references; safe to run in a worker
    process. turb_ppm is part of the cache key but does not affect
    the maze (kept for signature compatibility)."""
    _size = _valid_maze_size(size)
    if _size is None:
        raise ValueError(f"refusing to generate maze with invalid size {size!r}")
    size = _size
    rng = ConsensusRng(bytes.fromhex(seed_hex))
    density = density_ppm / 1_000_000.0
    maze = [[[True] * size for _ in range(size)] for _ in range(size)]

    def carve(x0, y0, z0, x1, y1, z1):
        width, depth, height = x1 - x0, y1 - y0, z1 - z0
        if min(width, depth, height) <= 2:
            for z in range(z0, z1):
                for y in range(y0, y1):
                    for x in range(x0, x1):
                        maze[z][y][x] = False
            return
        axis = 0
        max_dim = width
        if depth > max_dim:
            axis = 1; max_dim = depth
        if height > max_dim:
            axis = 2
        bounds = [(x0, x1), (y0, y1), (z0, z1)]
        low, high = bounds[axis]
        split = rng.randbelow(high - low - 2) + low + 1
        bounds_a = [list(b) for b in bounds]
        bounds_b = [list(b) for b in bounds]
        bounds_a[axis][1] = split
        bounds_b[axis][0] = split + 1
        carve(bounds_a[0][0], bounds_a[1][0], bounds_a[2][0],
              bounds_a[0][1], bounds_a[1][1], bounds_a[2][1])
        carve(bounds_b[0][0], bounds_b[1][0], bounds_b[2][0],
              bounds_b[0][1], bounds_b[1][1], bounds_b[2][1])
        px = rng.randbelow(x1 - x0) + x0
        py = rng.randbelow(y1 - y0) + y0
        pz = rng.randbelow(z1 - z0) + z0
        passage = [px, py, pz]
        passage[axis] = split
        maze[passage[2]][passage[1]][passage[0]] = False
        adj = list(passage)
        adj[axis] += 1
        maze[adj[2]][adj[1]][adj[0]] = False

    carve(0, 0, 0, size, size, size)
    maze[0][0][0] = False
    maze[size - 1][size - 1][size - 1] = False

    # R35 (N2b): running open-cell count, kept exact across the
    # loops below (-1 per accepted wall) and passed to the full
    # is_connected calls, instead of a full O(N) recount per call.
    # The count expression is the dense branch of is_connected.
    _r35_open = sum(1 for zz in range(size) for yy in range(size) for xx in range(size) if not maze[zz][yy][xx])
    if not Maze3DGenerator.is_connected(maze, (0, 0, 0), (size - 1, size - 1, size - 1), total_open=_r35_open):
        log(f"[Maze] BSP carve not connected for size={size}, retrying with dense fill fallback", "warning", "pog0")
        maze = [[[True] * size for _ in range(size)] for _ in range(size)]
        for z in range(size):
            for y in range(size):
                for x in range(size):
                    maze[z][y][x] = False
        maze[0][0][0] = False
        maze[size - 1][size - 1][size - 1] = False
        _r35_open = size * size * size

    # R51-IMPORT-1: bitmask mirror of the dense maze (bit set iff the
    # cell is open), kept in sync with the two wall loops below, plus
    # the per-size boundary masks. The articulation test runs on this
    # mirror instead of the tuple/set BFS; the dense maze stays the
    # source of truth for everything else (carve, RNG, final
    # connectivity check, sparse conversion).
    _r51_masks = _maze_bit_masks(size)
    _r51_open_bits = 0
    for _r51_z in range(size):
        for _r51_y in range(size):
            for _r51_x in range(size):
                if not maze[_r51_z][_r51_y][_r51_x]:
                    _r51_open_bits |= (1 << ((_r51_z * size + _r51_y) * size + _r51_x))

    def _r51_try_wall(x, y, z):
        # FAST PATH (bit-identical): local 2-step articulation check
        # on the dense maze. If the candidate's open neighbours are
        # already connected via 2-step paths that avoid (x, y, z),
        # walling it cannot disconnect the maze, so keep it without
        # the bits BFS. Returns None when it cannot prove safety;
        # then the original bits test runs unchanged below.
        # The check consumes no RNG, so the stream is untouched.
        nonlocal _r51_open_bits
        if _local_wall_keeps_connected(maze, size, x, y, z):
            _r51_open_bits &= ~(1 << ((z * size + y) * size + x))
            maze[z][y][x] = True
            return True
        _r51_c = (z * size + y) * size + x
        maze[z][y][x] = True
        _r51_open_wo_c = _r51_open_bits & ~(1 << _r51_c)
        _r51_r = _wall_keeps_connected_bidir(_r51_open_wo_c, size, x, y, z, _r51_masks)
        if _r51_r is None:
            _r51_r = Maze3DGenerator._wall_keeps_connected(maze, size, x, y, z)
        if not _r51_r:
            maze[z][y][x] = False
            return False
        _r51_open_bits = _r51_open_wo_c
        return True

    density_ratio = max(0.25, min(0.90, density_ppm / 1_000_000.0))
    open_cells = [(x, y, z) for z in range(size) for y in range(size) for x in range(size)
                   if not maze[z][y][x] and (x, y, z) not in ((0,0,0), (size-1,size-1,size-1))]
    for i in range(len(open_cells) - 1, 0, -1):
        j = rng.randbelow(i + 1)
        open_cells[i], open_cells[j] = open_cells[j], open_cells[i]
    extra = int(len(open_cells) * density_ratio)
    for x, y, z in open_cells[:extra]:
        # R51-IMPORT-1: bitset articulation test (same decision as
        # the old _wall_keeps_connected call; see _r51_try_wall).
        # On keep, the running open count drops by one (N2b).
        if _r51_try_wall(x, y, z):
            _r35_open -= 1

    corridor_threshold = 2
    corridor_chance = 95
    for axis in range(3):
        for a in range(size):
            for b in range(size):
                run = 0
                for c in range(size):
                    coords = [0, 0, 0]
                    coords[axis] = c
                    coords[(axis+1)%3] = a
                    coords[(axis+2)%3] = b
                    x, y, z = coords
                    if not maze[z][y][x]:
                        run += 1
                        if run >= corridor_threshold and rng.randbelow(100) < corridor_chance:
                            if (x, y, z) not in [(0, 0, 0), (size-1, size-1, size-1)]:
                                # R51-IMPORT-1: bitset articulation test;
                                # running open count drops by one on keep.
                                if _r51_try_wall(x, y, z):
                                    _r35_open -= 1
                                run = 0
                    else:
                        run = 0

    if not Maze3DGenerator.is_connected(maze, (0, 0, 0), (size - 1, size - 1, size - 1), total_open=_r35_open):
        log(f"[Maze] Final connectivity check failed for size={size}, reverting extra walls", "warning", "pog0")
        maze = [[[False] * size for _ in range(size)] for _ in range(size)]
        for z in range(size):
            for y in range(size):
                for x in range(size):
                    maze[z][y][x] = False
        maze[0][0][0] = False
        maze[size-1][size-1][size-1] = False

    sparse = dense_to_sparse(maze)
    return sparse


def _local_wall_keeps_connected(maze, size, x, y, z):
    """Local 2-step articulation check on the dense maze.

    Returns True only if walling the open cell (x, y, z) provably
    keeps the maze connected, else None (cannot prove -> caller runs
    the full bits BFS). The candidate's open neighbours are linked
    when they share an open diagonal cell (a cell adjacent to both,
    other than the candidate). If all open neighbours end up in one
    component through such 2-step links, the candidate is not an
    articulation point and the wall is safe. A cell with 0 open
    neighbours returns None (the original code falls back to the
    full is_connected check there); a cell with exactly 1 open
    neighbour is a leaf -> True (same as the bits BFS). No RNG.
    """
    nbrs = []
    if x > 0 and not maze[z][y][x - 1]:
        nbrs.append(0)
    if x < size - 1 and not maze[z][y][x + 1]:
        nbrs.append(1)
    if y > 0 and not maze[z][y - 1][x]:
        nbrs.append(2)
    if y < size - 1 and not maze[z][y + 1][x]:
        nbrs.append(3)
    if z > 0 and not maze[z - 1][y][x]:
        nbrs.append(4)
    if z < size - 1 and not maze[z + 1][y][x]:
        nbrs.append(5)
    if not nbrs:
        return None
    if len(nbrs) == 1:
        return True
    # unit vectors for the 6 directions, in nbrs order
    vecs = ((-1, 0, 0), (1, 0, 0), (0, -1, 0), (0, 1, 0), (0, 0, -1), (0, 0, 1))
    parent = list(range(len(nbrs)))

    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    for i in range(len(nbrs)):
        for j in range(i + 1, len(nbrs)):
            ux, uy, uz = vecs[nbrs[i]]
            vx, vy, vz = vecs[nbrs[j]]
            # neighbours on the same axis are opposite: no shared diagonal
            if ux == -vx and uy == -vy and uz == -vz:
                continue
            # the shared diagonal cell: candidate + u + v
            dx, dy, dz = x + ux + vx, y + uy + vy, z + uz + vz
            if 0 <= dx < size and 0 <= dy < size and 0 <= dz < size and not maze[dz][dy][dx]:
                ri, rj = find(i), find(j)
                if ri != rj:
                    parent[ri] = rj
    r0 = find(0)
    if all(find(i) == r0 for i in range(len(nbrs))):
        return True
    return None


def _local_maze_root(sparse):
    """Same root as PoSWConsensus._calculate_maze_root for a SparseMaze."""
    flat = bytearray()
    size = sparse.size
    walls = sparse.walls
    for zz in range(size):
        for yy in range(size):
            for xx in range(size):
                flat.append(1 if (xx, yy, zz) in walls else 0)
    return _keccak256(bytes(flat)).hex()


def _wall_keeps_connected_bidir(open_wo_c, size, x, y, z, masks):
    """Bidirectional version of _wall_keeps_connected_bits.

    Same predicate (True iff every open neighbour of (x, y, z) is
    reachable from the first open neighbour in the graph without the
    candidate cell; False iff some neighbour is unreachable; None iff
    no open neighbours), decided faster. Forward BFS from the first
    open neighbour, backward BFS from each other open neighbour one
    at a time, sharing the forward visited set across targets and
    always expanding the smaller frontier. For a reachable target the
    frontiers meet in the middle (radius halves); for an unreachable
    target the smaller component empties first and we stop without
    exploring the giant component. No RNG consumed.
    """
    c = (z * size + y) * size + x
    nbrs = []
    if x > 0 and (open_wo_c >> (c - 1)) & 1:
        nbrs.append(c - 1)
    if x < size - 1 and (open_wo_c >> (c + 1)) & 1:
        nbrs.append(c + 1)
    if y > 0 and (open_wo_c >> (c - size)) & 1:
        nbrs.append(c - size)
    if y < size - 1 and (open_wo_c >> (c + size)) & 1:
        nbrs.append(c + size)
    if z > 0 and (open_wo_c >> (c - size * size)) & 1:
        nbrs.append(c - size * size)
    if z < size - 1 and (open_wo_c >> (c + size * size)) & 1:
        nbrs.append(c + size * size)
    if not nbrs:
        return None
    if len(nbrs) == 1:
        return True
    not_x0, not_xmax, not_y0, not_ymax, not_z0, not_zmax = masks
    sq = size * size

    def expand(frontier, visited):
        nxt = (((frontier << 1) & not_x0) | ((frontier >> 1) & not_xmax)
               | ((frontier << size) & not_y0) | ((frontier >> size) & not_ymax)
               | ((frontier << sq) & not_z0) | ((frontier >> sq) & not_zmax))
        nxt &= open_wo_c
        nxt &= ~visited
        return nxt

    fwd_visited = 1 << nbrs[0]
    fwd_front = fwd_visited
    for t in nbrs[1:]:
        if (fwd_visited >> t) & 1:
            continue
        bwd_visited = 1 << t
        bwd_front = bwd_visited
        while True:
            if fwd_visited & bwd_visited:
                break  # frontiers met -> t reachable
            if not fwd_front or not bwd_front:
                return False  # a side exhausted with no meet -> unreachable
            if fwd_front.bit_count() <= bwd_front.bit_count():
                nxt = expand(fwd_front, fwd_visited)
                fwd_visited |= nxt
                fwd_front = nxt
            else:
                nxt = expand(bwd_front, bwd_visited)
                bwd_visited |= nxt
                bwd_front = nxt
    return True

# ---------------------------------------------------------------------------
# R63: local maze generation.
# _generate_maze_pure / ConsensusRng / SparseMaze / _wall_keeps_connected_*
# are a VERBATIM port of the node generation (maze_fast.py), including
# the bit-identical bidirectional wall-connectivity fast path. The miner
# generates its maze locally from the seed the node sends, verifies the
# result against the node-sent maze_root, and falls back to the node-sent
# maze on any mismatch or failure. The node still generates for
# verification (cached) exactly as today.
# ---------------------------------------------------------------------------
# MINER-CACHE-1: a giant maze (size 52) takes 43-47 s to generate.
# maze_init, every maze_state resync and every reconnect used to
# regenerate the IDENTICAL maze (same seed/size/root), and the sync
# event was only set after generation -- so each 5 s get_maze_state
# re-send queued another 43 s generation and the miner looped
# move-timeout -> resync -> regen forever. Cache by
# (seed,size,density,turb), single-flight concurrent callers, store
# immutable flat bytes and materialise a fresh mutable dense copy
# per hit (sealed-wall handling mutates self.maze).
import threading as _threading
from collections import OrderedDict as _OrderedDict
_LOCAL_GEN_CACHE = _OrderedDict()   # key -> (flat_bytes, root)
_LOCAL_GEN_INFLIGHT = {}            # key -> [Event, result_or_None]
_LOCAL_GEN_LOCK = _threading.Lock()
_LOCAL_GEN_CACHE_MAX = 4
_LOCAL_GEN_STATS = {"generated": 0, "cache_hits": 0, "singleflight_waits": 0}

def _dense_from_flat(flat, size):
    maze = []
    i = 0
    for _z in range(size):
        plane = []
        for _y in range(size):
            plane.append([bool(b) for b in flat[i:i + size]])
            i += size
        maze.append(plane)
    return maze

def _local_gen_dense(seed_hex, size, density_ppm, turb_ppm):
    """Generate a maze locally. Returns (dense_maze, root_hex) or None.
    Cached + single-flight: repeat calls with the same seed/size
    (maze_init / maze_state / reconnect) return in milliseconds."""
    try:
        key = (str(seed_hex).lower(), int(size), int(density_ppm), int(turb_ppm))
    except Exception:
        return None
    while True:
        with _LOCAL_GEN_LOCK:
            hit = _LOCAL_GEN_CACHE.get(key)
            if hit is not None:
                _LOCAL_GEN_CACHE.move_to_end(key)
                _LOCAL_GEN_STATS["cache_hits"] += 1
                flat, root = hit
                return (_dense_from_flat(flat, key[1]), root)
            slot = _LOCAL_GEN_INFLIGHT.get(key)
            if slot is None:
                slot = [_threading.Event(), None]
                _LOCAL_GEN_INFLIGHT[key] = slot
                break  # we are the generator
            _LOCAL_GEN_STATS["singleflight_waits"] += 1
        slot[0].wait()  # another thread is generating this exact maze
        if slot[1] is not None:
            flat, root = slot[1]
            return (_dense_from_flat(flat, key[1]), root)
        # generator failed: loop and retry as generator
    try:
        _sp = _generate_maze_pure(seed_hex, size, density_ppm, turb_ppm)
        dense = sparse_to_dense(_sp)
        root = _local_maze_root(_sp)
        flat = bytes(1 if dense[z][y][x] else 0
                     for z in range(key[1]) for y in range(key[1])
                     for x in range(key[1]))
        with _LOCAL_GEN_LOCK:
            _LOCAL_GEN_CACHE[key] = (flat, root)
            _LOCAL_GEN_CACHE.move_to_end(key)
            while len(_LOCAL_GEN_CACHE) > _LOCAL_GEN_CACHE_MAX:
                _LOCAL_GEN_CACHE.popitem(last=False)
            _LOCAL_GEN_STATS["generated"] += 1
            slot[1] = (flat, root)
        return (dense, root)
    except Exception:
        return None
    finally:
        with _LOCAL_GEN_LOCK:
            _LOCAL_GEN_INFLIGHT.pop(key, None)
        slot[0].set()

def _gc_build_draw_response(data, miner_id, dense, root):
    """GIVE-CHECK: build draw_response from a locally drawn maze.
    cells are the flat-index cells (idx = (z*size+y)*size+x, 1=wall)
    and transcript = sha256(secret + root + cells) with ":" separators
    and raw 0/1 cell bytes -- the exact contract node.py checks.
    Returns None on malformed challenge input."""
    try:
        size = int(data.get("size"))
        secret = data.get("secret")
        indices = data.get("sample_indices")
        if not isinstance(secret, str) or not secret or len(secret) > 128:
            return None
        if not isinstance(indices, list) or not (1 <= len(indices) <= 64):
            return None
        if dense is None or len(dense) != size or not isinstance(root, str):
            return None
        cells = []
        for idx in indices:
            if isinstance(idx, bool) or not isinstance(idx, int):
                return None
            if not (0 <= idx < size * size * size):
                return None
            z, rem = divmod(idx, size * size)
            y, x = divmod(rem, size)
            cells.append(1 if dense[z][y][x] else 0)
        transcript = hashlib.sha256(
            f"{secret}:{root.lower()}:".encode() + bytes(cells)).hexdigest()
        return {"type": "draw_response", "miner_id": miner_id,
                "root": root.lower(), "cells": cells, "transcript": transcript}
    except Exception:
        return None

def pubkey_to_address(pub_hex: str) -> str:
    pub_hex = pub_hex.removeprefix("0x")
    if pub_hex.startswith("04"):
        pub_bytes = bytes.fromhex(pub_hex)
        return "0x" + _keccak256(pub_bytes[1:])[-20:].hex()
    return "0x" + pub_hex

def generate_keypair():
    priv = ec.generate_private_key(ec.SECP256K1())
    priv_int = priv.private_numbers().private_value
    priv_hex = priv_int.to_bytes(32, "big").hex()
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(serialization.Encoding.X962,
                                 serialization.PublicFormat.UncompressedPoint)
    addr = "0x" + _keccak256(pub_bytes[1:])[-20:].hex()
    pqc_pub, pqc_priv = b"", b""
    if PQC_AVAILABLE:
        pqc_pub, pqc_priv = pqc_keygen()
    return addr, priv_hex, pub_bytes.hex(), pqc_pub.hex(), pqc_priv.hex()

def generate_maze_key():
    priv = ec.generate_private_key(ec.SECP256K1())
    priv_hex = priv.private_numbers().private_value.to_bytes(32, "big").hex()
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(serialization.Encoding.X962,
                                 serialization.PublicFormat.UncompressedPoint)
    return priv_hex, pub_bytes.hex()

def _pubkey_from_privkey(priv_hex: str) -> str:
    pk = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())
    pub_bytes = pk.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
    return pub_bytes.hex()
def _norm_maze_key(k):
    if isinstance(k, dict):
        priv, pub = k.get("priv", ""), k.get("pub", "")
    elif isinstance(k, (list, tuple)) and len(k) == 2:
        priv, pub = k[0], k[1]
    else:
        return None
    priv, pub = str(priv).strip(), str(pub).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", priv):
        return None
    try:
        derived = pubkey_from_priv(priv)
    except Exception:
        return None
    if pub.lower() not in (derived.lower(), ""):
        return None
    return priv, derived

def load_settings():
    if not os.path.exists(SETTINGS_FILE):
        return dict(DEFAULT_SETTINGS)
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as exc:
        raise RuntimeError(
            f"Cannot read miner settings at {SETTINGS_FILE}: {exc}. "
            "Move the whole miner folder somewhere writable (Downloads or Documents), not Program Files."
        ) from exc
    settings = dict(DEFAULT_SETTINGS)
    settings.update(data)
    return settings
def save_settings(settings):
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings, f, indent=2)
    except OSError as exc:
        raise RuntimeError(
            f"Cannot save miner settings at {SETTINGS_FILE}: {exc}. "
            "Move the whole miner folder somewhere writable (Downloads or Documents), not Program Files, then run it again."
        ) from exc
    try:
        os.chmod(SETTINGS_FILE, 0o600)
    except Exception:
        pass

def load_wallet():
    settings = load_settings()
    if settings.get("_encrypted"):
        passphrase = _get_passphrase()
        if not passphrase:
            print(f"{RED}  No passphrase provided{RST}")
            raise SystemExit(1)
        settings = _decrypt_settings_keys(settings, passphrase)
        if settings is None:
            print(f"{RED}  Wrong passphrase — refusing to continue (your wallet is NOT overwritten){RST}")
            raise SystemExit(1)
    raw = settings.get("maze_keys", [])
    if not raw and settings.get("mazepriv") and settings.get("mazepub"):
        raw = [[settings["mazepriv"], settings["mazepub"]]]
    maze_keys = []
    for k in raw:
        ok = _norm_maze_key(k)
        if ok:
            maze_keys.append({"priv": ok[0], "pub": ok[1]})
    return settings.get("wallet") or "", settings.get("privkey") or "", maze_keys
def load_wallet_full():
    settings = load_settings()
    if settings.get("_encrypted"):
        passphrase = _get_passphrase()
        if not passphrase:
            print(f"{RED}  No passphrase provided{RST}")
            raise SystemExit(1)
        settings = _decrypt_settings_keys(settings, passphrase)
        if settings is None:
            print(f"{RED}  Wrong passphrase — refusing to continue{RST}")
            raise SystemExit(1)
    raw = settings.get("maze_keys", [])
    if not raw and settings.get("mazepriv") and settings.get("mazepub"):
        raw = [[settings["mazepriv"], settings["mazepub"]]]
    maze_keys = []
    for k in raw:
        ok = _norm_maze_key(k)
        if ok:
            maze_keys.append({"priv": ok[0], "pub": ok[1]})
    pqc_pub = bytes.fromhex(settings.get("pqc_pub", "")) if settings.get("pqc_pub") else b""
    pqc_priv = bytes.fromhex(settings.get("pqc_priv", "")) if settings.get("pqc_priv") else b""
    return settings.get("wallet") or "", settings.get("privkey") or "", maze_keys, pqc_pub, pqc_priv

def save_wallet(addr, priv, maze_keys=None, pqc_pub=b"", pqc_priv=b""):
    settings = load_settings()
    keys = []
    seen = set()
    for k in (maze_keys or []):
        ok = _norm_maze_key(k)
        if not ok or ok[0] in seen:
            continue
        seen.add(ok[0])
        keys.append({"priv": ok[0], "pub": ok[1]})
    settings["wallet"] = addr
    settings["privkey"] = priv
    settings["maze_keys"] = keys
    if pqc_pub and pqc_priv:
        settings["pqc_pub"] = pqc_pub.hex() if isinstance(pqc_pub, bytes) else pqc_pub
        settings["pqc_priv"] = pqc_priv.hex() if isinstance(pqc_priv, bytes) else pqc_priv
    passphrase = _get_passphrase(confirm=True)
    if passphrase:
        settings = _encrypt_settings_keys(settings, passphrase)
    save_settings(settings)

def new_maze_key(maze_keys):
    mp, mz = generate_maze_key()
    maze_keys.append({"priv": mp, "pub": mz})
    _persist_maze_keys(maze_keys)
    return mp, mz

def _persist_maze_keys(maze_keys: list) -> None:
    """Write maze_keys to disk without touching privkey/pqc_priv. If the
    on-disk file has an encrypted privkey, preserve the encrypted blob even
    if the in-memory settings object holds a plaintext copy."""
    disk = load_settings()
    disk["maze_keys"] = maze_keys
    save_settings(disk)


def choose_maze_key(maze_keys):
    print(f"\n{_c(CYN, 'Maze key selection')}{RST}")
    print(f"  You have {len(maze_keys)} maze key(s) in {SETTINGS_FILE}."
          f" Each owns ONE maze cube + progress on the node.\n")
    for i, k in enumerate(maze_keys):
        print(f"  #{i+1}: {k['pub'][:20]}... (priv {k['priv'][:8]}...)")
    print(f"\n  N: create a NEW maze key")
    print(f"  E: enter an existing maze private key hex")
    try:
        choice = input(f"\n{_c(CYN, 'Choose maze key [#, N, or E]: ')}{RST}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        choice = ""

    # Default: reuse the first existing key. Only make a new one if the user
    # explicitly asked (choice == "n"), or if there are no keys at all.
    if not choice:
        if maze_keys:
            return maze_keys[0]["priv"], maze_keys[0]["pub"]
        choice = "n"

    if choice == "n":
        return new_maze_key(maze_keys)

    if choice == "e":
        try:
            mp = input(f"{_c(CYN, 'Maze private key hex: ')}{RST}").strip()
        except (EOFError, KeyboardInterrupt):
            mp = ""
        if mp.startswith(("0x", "0X")):
            mp = mp[2:]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", mp):
            print(f"{_c(RED, 'Not a valid 32-byte hex key.')}{RST}")
            if maze_keys:
                print(f"{_c(YLW, 'Reusing first existing maze key.')}{RST}")
                return maze_keys[0]["priv"], maze_keys[0]["pub"]
            return new_maze_key(maze_keys)
        mz = pubkey_from_priv(mp)
        for k in maze_keys:
            if k["priv"] == mp:
                return mp, mz
        maze_keys.append({"priv": mp, "pub": mz})
        _persist_maze_keys(maze_keys)
        print(f"{_c(GRN, 'Maze key added:')} {mz[:20]}...{RST}")
        return mp, mz

    try:
        idx = int(choice) - 1
        if 0 <= idx < len(maze_keys):
            return maze_keys[idx]["priv"], maze_keys[idx]["pub"]
    except (ValueError, TypeError):
        pass

    if maze_keys:
        print(f"{_c(YLW, 'Unrecognized choice; reusing first existing maze key.')}{RST}")
        return maze_keys[0]["priv"], maze_keys[0]["pub"]
    return new_maze_key(maze_keys)

def _node_list_paths():
    paths = []
    try:
        paths.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "node_list.py"))
    except Exception:
        pass
    paths.append(os.path.join(os.getcwd(), "node_list.py"))
    out = []
    for p in paths:
        if p not in out:
            out.append(p)
    return out


def load_fallback_nodes():
    """Fallback node URLs from node_list.py beside this miner.

    node_list.py holds FALLBACK_NODES = ["62.83.173.198", ...] -- bare
    IPs/hosts, host:port, or ws:// / wss:// URLs, tried in list order.
    A missing or broken node_list.py never stops the miner: it falls
    back to the built-in seed node."""
    for path in _node_list_paths():
        if not os.path.isfile(path):
            continue
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("munex_node_list", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            entries = getattr(mod, "FALLBACK_NODES", None)
            if not isinstance(entries, (list, tuple)):
                raise ValueError("FALLBACK_NODES is not a list")
            urls = []
            for entry in entries:
                kind, value = _normalize_node_input(str(entry))
                if kind == "url" and value not in urls:
                    urls.append(value)
                elif kind != "url":
                    log(f"node_list.py: skipping invalid entry {entry!r}", "warning", "net0")
            if urls:
                return urls
            log("node_list.py: no usable entries, using built-in seed node", "warning", "net0")
            return [FALLBACK_NODE]
        except Exception as e:
            log(f"node_list.py: could not load ({type(e).__name__}: {e}), using built-in seed node", "warning", "net0")
            return [FALLBACK_NODE]
    return [FALLBACK_NODE]


async def discover_nodes(settings: dict, force_refresh: bool = False) -> list:
    """Candidate WS URLs, in order:
       1. the user-pinned node_url (typed at the prompt / --node), if any
       2. fallback nodes from node_list.py beside the miner, in list
          order (first reachable is used); built-in seed 62.83.173.198
          when node_list.py is missing or broken.
    No automatic node discovery: users connect to nodes manually."""
    candidates, seen = [], set()
    def add(u):
        if u and u not in seen:
            seen.add(u); candidates.append(u)
    add((settings.get("node_url") or "").strip() or None)
    for u in load_fallback_nodes():
        add(u)
    return candidates


def _load_miner_peers() -> dict:
    """Read miner_peers.json. Returns {} on missing/corrupt file."""
    try:
        with open(MINER_PEERS_FILE, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_miner_peers(peers: dict) -> None:
    """Atomically write the peer cache, keeping only the PEER_CACHE_MAX most
    recently seen entries."""
    items = sorted(peers.items(), key=lambda kv: kv[1].get("last_seen", 0), reverse=True)
    pruned = dict(items[:PEER_CACHE_MAX])
    # R42: two miners on one device shared one .tmp; the replace
    # collided (WinError 32). A per-process tmp makes the collision
    # impossible; the shared cache file itself is still shared.
    tmp = MINER_PEERS_FILE + f".{os.getpid()}.tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(pruned, f, indent=2)
        os.replace(tmp, MINER_PEERS_FILE)
    except OSError as e:
        log(f"miner_peers save failed: {e}", "warning", "net0")


def _record_peer_ok(url: str, node_id: str = "") -> None:
    """Mark a URL as recently reachable and reset its failure count."""
    peers = _load_miner_peers()
    e = peers.get(url) or {}
    e["last_seen"] = time.time()
    e["failures"] = 0
    if node_id:
        e["node_id"] = node_id
    peers[url] = e
    _save_miner_peers(peers)


def _record_peer_fail(url: str) -> None:
    """Increment a URL's failure count without touching last_seen."""
    peers = _load_miner_peers()
    e = peers.get(url) or {}
    e.setdefault("last_seen", 0)
    e["failures"] = int(e.get("failures", 0)) + 1
    peers[url] = e
    _save_miner_peers(peers)


def a_star(maze, start, goal, known_walls=None, ghost=None, max_nodes=10000, forbidden=None):
    size = len(maze)
    if known_walls is None:
        known_walls = set()
    if start == goal:
        return []
    if not (0 <= start[0] < size and 0 <= start[1] < size and 0 <= start[2] < size):
        return None
    if not (0 <= goal[0] < size and 0 <= goal[1] < size and 0 <= goal[2] < size):
        return None
    if maze[start[2]][start[1]][start[0]] == 1 or maze[goal[2]][goal[1]][goal[0]] == 1:
        return None
    gx, gy, gz = goal
    # heap holds (f, g, pos)
    open_set = [(0, 0, start)]
    came_from = {}
    g_score = {start: 0}
    visited_count = 0
    ghost_t = tuple(ghost) if ghost else None

    while open_set and visited_count < max_nodes:
        _, cur_g, cur = heapq.heappop(open_set)
        visited_count += 1
        if cur == goal:
            path = []
            while cur in came_from:
                path.append(cur)
                cur = came_from[cur]
            path.reverse()
            return path

        cx, cy, cz = cur
        for dx, dy, dz in DIR_OFFSETS:
            nx, ny, nz = cx+dx, cy+dy, cz+dz
            if not (0 <= nx < size and 0 <= ny < size and 0 <= nz < size):
                continue
            if maze[nz][ny][nx] == 1 or (nx, ny, nz) in known_walls:
                continue

            nxt = (nx, ny, nz)
            step_cost = 1
            if forbidden and nxt in forbidden:
                step_cost += 30          # CPU-TARGET-3: soft-avoid (deep planner)
            if ghost_t:
                gd = abs(nx - ghost_t[0]) + abs(ny - ghost_t[1]) + abs(nz - ghost_t[2])
                if gd == 0:
                    step_cost += 100
                elif gd == 1:
                    step_cost += 20
                elif gd == 2:
                    step_cost += 5

            tentative = cur_g + step_cost
            if tentative < g_score.get(nxt, float('inf')):
                came_from[nxt] = cur
                g_score[nxt] = tentative
                h = abs(nx-gx) + abs(ny-gy) + abs(nz-gz)
                heapq.heappush(open_set, (tentative + h, tentative, nxt))
    return None

def bfs_explore(maze, start, goal, known_walls=None, ghost=None, max_steps=5000):
    size = len(maze)
    if known_walls is None:
        known_walls = set()
    if not (0 <= start[0] < size and 0 <= start[1] < size and 0 <= start[2] < size):
        return None
    if not (0 <= goal[0] < size and 0 <= goal[1] < size and 0 <= goal[2] < size):
        return None
    if maze[start[2]][start[1]][start[0]] == 1 or maze[goal[2]][goal[1]][goal[0]] == 1:
        return None

    queue = deque([start])
    came_from = {}
    visited = {start}
    steps = 0
    best_cell = None
    best_dist = 999999

    while queue and steps < max_steps:
        cur = queue.popleft()
        cx, cy, cz = cur
        steps += 1
        d_goal = abs(cx - goal[0]) + abs(cy - goal[1]) + abs(cz - goal[2])
        if d_goal < best_dist:   # MAPFIX-1: start counts, so a closest-already position yields None, not a ping-pong
            best_dist = d_goal
            best_cell = cur

        if cur == goal:
            path = []
            while cur in came_from:
                path.append(cur)
                cur = came_from[cur]
            path.reverse()
            return path

        for dx, dy, dz in DIR_OFFSETS:
            nx, ny, nz = cx+dx, cy+dy, cz+dz
            if not (0 <= nx < size and 0 <= ny < size and 0 <= nz < size):
                continue
            if maze[nz][ny][nx] == 1 or (nx, ny, nz) in known_walls:
                continue
            nxt = (nx, ny, nz)
            if nxt not in visited:
                visited.add(nxt)
                came_from[nxt] = cur
                queue.append(nxt)

    if best_cell and best_cell in came_from:
        path = []
        cur = best_cell
        while cur in came_from:
            path.append(cur)
            cur = came_from[cur]
        path.reverse()
        return path
    return None

def bfs_distance(maze, start, target, known_walls=None, max_steps=100):
    size = len(maze)
    if known_walls is None:
        known_walls = set()
    if start == target:
        return 0
    if not (0 <= start[0] < size and 0 <= start[1] < size and 0 <= start[2] < size):
        return 9999
    if not (0 <= target[0] < size and 0 <= target[1] < size and 0 <= target[2] < size):
        return 9999
    queue = deque([(start, 0)])
    visited = {start}
    while queue:
        cur, dist = queue.popleft()
        if dist >= max_steps:
            continue
        cx, cy, cz = cur
        for dx, dy, dz in DIR_OFFSETS:
            nx, ny, nz = cx+dx, cy+dy, cz+dz
            if not (0 <= nx < size and 0 <= ny < size and 0 <= nz < size):
                continue
            if maze[nz][ny][nx] == 1 or (nx, ny, nz) in known_walls:
                continue
            nxt = (nx, ny, nz)
            if nxt == target:
                return dist + 1
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, dist + 1))
    return 9999

def random_valid_move(maze, pos, known_walls=None, forbidden_positions=None):
    size = len(maze)
    if known_walls is None:
        known_walls = set()
    if forbidden_positions is None:
        forbidden_positions = set()
    x, y, z = pos
    candidates = []
    fallback_candidates = []
    for idx, (dx, dy, dz) in enumerate(DIR_OFFSETS):
        nx, ny, nz = x+dx, y+dy, z+dz
        if 0 <= nx < size and 0 <= ny < size and 0 <= nz < size:
            if maze[nz][ny][nx] == 0 and (nx, ny, nz) not in known_walls:
                fallback_candidates.append(idx)
                if (nx, ny, nz) not in forbidden_positions:
                    candidates.append(idx)
    if candidates:
        return random.choice(candidates)
    if fallback_candidates:
        return random.choice(fallback_candidates)
    return -1

def solve_pow(seed, difficulty):
    nonce = 0
    while True:
        data = f"{seed}{nonce}".encode()
        digest = hashlib.sha256(data).digest()
        if int.from_bytes(digest, 'big') >> (256 - difficulty) == 0:
            return nonce
        nonce += 1


def _clamp_cpu_percent(v, default=50) -> int:
    """Parse a CPU target out of 100. Garbage/None -> default; clamps 1..100."""
    try:
        n = int(str(v).strip().rstrip("%"))
    except (TypeError, ValueError, AttributeError):
        return default
    return min(100, max(1, n))


def _pow_worker_count(intensity: float, max_workers: int) -> int:
    """Map governor intensity [0,1] to PoW solver threads [1,max_workers]."""
    try:
        f = min(max(float(intensity), 0.0), 1.0)
    except (TypeError, ValueError):
        f = 0.0
    try:
        m = max(1, int(max_workers))
    except (TypeError, ValueError):
        m = 1
    return 1 + round(f * (m - 1))


def _cpu_sample(extra: float = 0.0):
    """One CPU snapshot: (process user+sys seconds [+ `extra` = worker-process
    CPU seconds, CPU-TARGET-3], wall seconds). Never raises."""
    try:
        t = os.times()
        return (float(t[0]) + float(t[1]) + float(extra or 0.0), time.time())
    except Exception:
        return (0.0, time.time())


def _cpu_pct(prev, cur, ncpu: int):
    """Process CPU% between two _cpu_sample() snapshots, normalized by core
    count. prev is None on the first call (no baseline yet) -> None. Pure;
    unit-testable."""
    try:
        if prev is None or cur is None:
            return None
        dproc = float(cur[0]) - float(prev[0])
        dwall = float(cur[1]) - float(prev[1])
        if dwall <= 1e-6:
            return 0.0
        n = max(1, int(ncpu or 1))
        return max(0.0, dproc / dwall / n * 100.0)
    except (TypeError, ValueError, IndexError):
        return None


def _reconcile_block_submission(pending, upd_block_id, balance_now):
    """Confirm a submitted block against node truth (pure; unit-testable).

    pending: None or dict(id, reward, balance_at_submit). upd_block_id: the
    block id from a node block_height_update. balance_now: our latest
    node-reported balance (None when unknown).
    Returns (confirmed, reason) with confirmed True/False/None:
      None + "none-pending"  — nothing submitted.
      None + "waiting"       — chain has not advanced past the submission.
      None + "unknown"       — advanced, but no balance to judge by yet.
      True + "confirmed"     — chain advanced AND balance grew by >= reward
        (minus _CONFIRM_FEE_TOLERANCE for interim move fees).
      False + "unconfirmed"  — chain advanced past it with no such credit
        (rejected or orphaned submission; never counted).
    """
    if not pending:
        return None, "none-pending"
    try:
        bid = int(upd_block_id)
        pid = int(pending.get("id", -1))
    except (TypeError, ValueError):
        return None, "bad-update"
    if bid < pid:
        return None, "waiting"
    if balance_now is None:
        return None, "unknown"
    try:
        bal = int(balance_now)
        base = int(pending.get("balance_at_submit", 0) or 0)
        rew = int(pending.get("reward", 0) or 0)
    except (TypeError, ValueError):
        return None, "unknown"
    if bal >= base + rew - _CONFIRM_FEE_TOLERANCE:
        return True, "confirmed"
    return False, "unconfirmed"


# Balance tolerance for submission confirmation: interim move/fee spend in
# the submit→confirm window is orders of magnitude below one block reward
# (fees are ~1e2 subunits vs 1e6 reward), so a missing full reward means the
# submission was not credited. Documented, not consensus.
_CONFIRM_FEE_TOLERANCE = 100_000


def solve_pow_range(seed, difficulty, start: int, stride: int, stop, duty: float = 1.0) -> object:
    """One parallel PoW worker: nonces start, start+stride, ... Checking
    `stop` every 2048 hashes so a sibling's win cancels promptly. Returns
    the nonce or None. Any valid nonce is accepted by the node (no
    minimality rule), so first-found wins.
    CPU-TARGET-2: `duty` in (0,1] throttles sustained draw for low CPU
    targets — after each 2048-hash block the worker sleeps
    block_time*(1-duty)/duty, converging sustained use toward duty of one
    core. duty=1.0 (default) preserves the unthrottled path exactly."""
    try:
        difficulty = int(difficulty)
    except (TypeError, ValueError):
        return None
    if stride < 1:
        stride = 1
    nonce = int(start)
    since_check = 0
    try:
        _duty = min(max(float(duty), 0.01), 1.0)
    except (TypeError, ValueError):
        _duty = 1.0
    _blk_t0 = time.perf_counter()
    while True:
        data = f"{seed}{nonce}".encode()
        digest = hashlib.sha256(data).digest()
        if int.from_bytes(digest, 'big') >> (256 - difficulty) == 0:
            return nonce
        nonce += stride
        since_check += 1
        if since_check >= 2048:
            since_check = 0
            if _duty < 1.0:
                _blk_dt = time.perf_counter() - _blk_t0
                _sleep = _blk_dt * (1.0 - _duty) / _duty
                if _sleep > 0:
                    time.sleep(min(_sleep, 5.0))
            _blk_t0 = time.perf_counter()
            try:
                if stop.is_set():
                    return None
            except (AttributeError, TypeError):
                pass


class _DummyStop:
    """Never-set stop event for single-worker duty runs."""
    def is_set(self):
        return False


def solve_pow_parallel(seed, difficulty, workers: int, executor, duty: float = 1.0) -> int:
    """Partition the nonce space round-robin across `workers` threads;
    first valid nonce wins, losers are cancelled. workers<=1 (or a broken
    executor) falls back to the single-threaded solve_pow. Returns -1 only
    if nothing was found (practically: never, without an external stop).
    `duty` is forwarded to every worker (CPU-TARGET-2); 1.0 = unthrottled."""
    try:
        workers = max(1, int(workers))
    except (TypeError, ValueError):
        workers = 1
    if executor is None:
        return solve_pow(seed, difficulty)
    if workers <= 1:
        # Single worker still honors duty (CPU-TARGET-2); the dummy stop
        # never fires, so semantics equal solve_pow plus throttling.
        return solve_pow_range(seed, difficulty, 0, 1, _DummyStop(), duty)
    import concurrent.futures as _cf
    stop = threading.Event()
    try:
        futs = [executor.submit(solve_pow_range, seed, difficulty, w, workers, stop, duty)
                for w in range(workers)]
    except (RuntimeError, AttributeError, TypeError):
        return solve_pow(seed, difficulty)
    try:
        for f in _cf.as_completed(futs):
            try:
                r = f.result()
            except Exception:
                continue
            if r is not None:
                stop.set()
                for p in futs:
                    p.cancel()
                return int(r)
    finally:
        stop.set()
    return -1


DQN_MODEL_JSON = "dqn_maze_model.json"
DQN_MODEL_PT = "dqn_maze_model.pt"


def dqn_model_path(miner_id, model_format="json"):
    # R42: per-miner legacy-DQN model file. Two miners on one
    # device/wallet shared one brain file; each miner gets its own.
    return f"dqn_maze_model_{miner_id}.pt" if model_format == "pt" else f"dqn_maze_model_{miner_id}.json"

# DQN-SAVE-ENOSYS-1: Android terminals / shared-storage (FUSE) filesystems
# can return Errno 38 (ENOSYS, "Function not implemented") for fsync,
# rename-over-existing (os.replace), or truncating an existing file with
# open(path, "w") -- even after hours of successful saves, e.g. when the
# storage provider changes under the app. The DQN model is only a
# training cache: a failed save must never stall or spam mining.
# Strategy: serialize first, write a unique tmp + fsync best-effort +
# os.replace (atomic on normal filesystems); on any OSError fall back to
# unlink+rename, then to a direct write of the target. Warn once per
# failure streak, reset the warning on the next successful save.
def _fsync_best_effort(f):
    try:
        os.fsync(f.fileno())
    except OSError:
        pass  # ENOSYS/EINVAL on Android FUSE etc.: durability hint only


def _direct_write_bytes(path, data):
    try:
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            _fsync_best_effort(f)
        return
    except OSError:
        pass
    # Truncate-over-existing unsupported (ENOSYS): remove, then create.
    try:
        os.unlink(path)
    except OSError:
        pass
    try:
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            _fsync_best_effort(f)
        return
    except OSError:
        pass
    # Last resort: overwrite in place without truncating; pad with
    # spaces (valid trailing JSON whitespace) if the old file was longer.
    with open(path, "r+b") as f:
        f.seek(0, os.SEEK_END)
        old_len = f.tell()
        f.seek(0)
        f.write(data)
        if old_len > len(data):
            f.write(b" " * (old_len - len(data)))
        f.flush()
        _fsync_best_effort(f)


def _write_model_json(path, snap):
    """Write model JSON; returns 'atomic' or 'direct'. Raises OSError
    only if every strategy failed."""
    data = json.dumps(snap).encode("utf-8")
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            _fsync_best_effort(f)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        _direct_write_bytes(path, data)
        return "direct"
    last_err = None
    for attempt in range(3):
        try:
            os.replace(tmp, path)
            return "atomic"
        except PermissionError as e:
            # Windows: target briefly held by AV/indexer/sync. Brief
            # bounded retry (save runs off the move loop).
            last_err = e
            if attempt < 2:
                time.sleep(0.05 * (attempt + 1))
        except OSError as e:
            last_err = e
            break
    # Rename-over-existing unsupported (ENOSYS on some Android FUSE):
    # unlink the target, then rename onto the now-absent name.
    try:
        os.unlink(path)
        os.replace(tmp, path)
        return "atomic"
    except OSError:
        pass
    try:
        os.unlink(tmp)
    except OSError:
        pass
    _direct_write_bytes(path, data)  # raises if this also fails
    return "direct"


def _model_save_failed(agent, label, e):
    if not getattr(agent, "_save_warned", False):
        agent._save_warned = True
        log(f"{label} save error: {e} (model is a training cache; "
            f"mining continues, further save errors suppressed until "
            f"a save succeeds)", "warning", "dqn0")


def _model_save_ok(agent):
    agent._save_warned = False


class DQNAgent:
    def __init__(self, state_size=40, action_size=6, hidden_size=64, model_format="json"):
        self.state_size = state_size
        self.action_size = action_size
        self.hidden_size = hidden_size
        self.model_format = model_format
        self.epsilon = 1.0
        self.epsilon_min = 0.05
        self.epsilon_decay = 0.9995
        self.gamma = 0.95
        self.lr = 0.001
        self.memory = deque(maxlen=5000)
        self.batch_size = 32
        self.update_target_every = 100
        self.steps_done = 0
        self.lock = threading.Lock()
        self._snapshot = None
        self._init_weights()

    def _init_weights(self):
        s1 = (2.0 / self.state_size) ** 0.5
        s2 = (2.0 / self.hidden_size) ** 0.5
        self.w1 = [[random.gauss(0, s1) for _ in range(self.hidden_size)] for _ in range(self.state_size)]
        self.b1 = [0.0] * self.hidden_size
        self.w2 = [[random.gauss(0, s2) for _ in range(self.action_size)] for _ in range(self.hidden_size)]
        self.b2 = [0.0] * self.action_size
        self.tw1 = [r[:] for r in self.w1]
        self.tb1 = self.b1[:]
        self.tw2 = [r[:] for r in self.w2]
        self.tb2 = self.b2[:]

    def forward(self, state, use_target=False):
        if use_target:
            w1, b1, w2, b2 = self.tw1, self.tb1, self.tw2, self.tb2
        else:
            with self.lock:
                w1 = [r[:] for r in self.w1]
                b1 = self.b1[:]
                w2 = [r[:] for r in self.w2]
                b2 = self.b2[:]
        return self._forward(state, w1, b1, w2, b2)

    def _forward(self, state, w1, b1, w2, b2):
        hidden = []
        for j in range(self.hidden_size):
            s = b1[j]
            for i in range(self.state_size):
                s += state[i] * w1[i][j]
            hidden.append(s if s > 0 else 0.0)
        output = []
        for k in range(self.action_size):
            s = b2[k]
            for j in range(self.hidden_size):
                s += hidden[j] * w2[j][k]
            output.append(s)
        return output, hidden

    def predict(self, state):
        output, _ = self.forward(state)
        return output

    def act(self, state, valid_actions=None):
        if random.random() < self.epsilon:
            if valid_actions:
                return random.choice(valid_actions)
            return random.randrange(self.action_size)
        q_vals = self.predict(state)
        if valid_actions:
            return max(valid_actions, key=lambda a: q_vals[a])
        return max(range(self.action_size), key=lambda a: q_vals[a])

    def remember(self, state, action, reward, next_state, done, expert=False):
        self.memory.append((state, action, reward, next_state, done))

    def replay(self):
        if len(self.memory) < self.batch_size:
            return
        batch = random.sample(self.memory, self.batch_size)
        with self.lock:
            w1 = [r[:] for r in self.w1]
            b1 = self.b1[:]
            w2 = [r[:] for r in self.w2]
            b2 = self.b2[:]
        dw1 = [[0.0]*self.hidden_size for _ in range(self.state_size)]
        db1 = [0.0]*self.hidden_size
        dw2 = [[0.0]*self.action_size for _ in range(self.hidden_size)]
        db2 = [0.0]*self.action_size
        for state, action, reward, next_state, done in batch:
            q_vals, hidden = self._forward(state, w1, b1, w2, b2)
            target = reward if done else reward + self.gamma * max(self._forward(next_state, self.tw1, self.tb1, self.tw2, self.tb2)[0])
            error = q_vals[action] - target
            for j in range(self.hidden_size):
                dw2[j][action] += hidden[j] * error
            db2[action] += error
            for j in range(self.hidden_size):
                grad = error * w2[j][action] * (1.0 if hidden[j] > 0 else 0.0)
                for i in range(self.state_size):
                    dw1[i][j] += state[i] * grad
                db1[j] += grad
        n = self.batch_size
        clip = 5.0
        with self.lock:
            for i in range(self.state_size):
                for j in range(self.hidden_size):
                    self.w1[i][j] -= self.lr * max(-clip, min(clip, dw1[i][j] / n))
            for j in range(self.hidden_size):
                self.b1[j] -= self.lr * max(-clip, min(clip, db1[j] / n))
            for j in range(self.hidden_size):
                for k in range(self.action_size):
                    self.w2[j][k] -= self.lr * max(-clip, min(clip, dw2[j][k] / n))
            for k in range(self.action_size):
                self.b2[k] -= self.lr * max(-clip, min(clip, db2[k] / n))
            self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)
            self.steps_done += 1
            if self.steps_done % self.update_target_every == 0:
                self.tw1 = [r[:] for r in self.w1]
                self.tb1 = self.b1[:]
                self.tw2 = [r[:] for r in self.w2]
                self.tb2 = self.b2[:]

    def save(self, path=None):
        if path is None:
            path = DQN_MODEL_PT if self.model_format == "pt" else DQN_MODEL_JSON
        try:
            with self.lock:
                snap = {"w1": [r[:] for r in self.w1], "b1": self.b1[:],
                        "w2": [r[:] for r in self.w2], "b2": self.b2[:],
                        "epsilon": self.epsilon, "steps": self.steps_done}
            _sl = getattr(self, "_save_lock", None)
            if _sl is None:
                _sl = self._save_lock = threading.Lock()
            with _sl:
                if self.model_format == "pt":
                    self._save_pt(path, snap)
                else:
                    self._save_json(path, snap)
            _model_save_ok(self)
        except (OSError, json.JSONDecodeError, TypeError) as e:
            _model_save_failed(self, "DQN", e)

    def _save_json(self, path, snap=None):
        if snap is None:
            with self.lock:
                snap = {"w1": [r[:] for r in self.w1], "b1": self.b1[:],
                        "w2": [r[:] for r in self.w2], "b2": self.b2[:],
                        "epsilon": self.epsilon, "steps": self.steps_done}
        _write_model_json(path, snap)

    def _save_pt(self, path, snap=None):
        try:
            import torch
            if snap is None:
                with self.lock:
                    snap = {"w1": [r[:] for r in self.w1], "b1": self.b1[:],
                            "w2": [r[:] for r in self.w2], "b2": self.b2[:],
                            "epsilon": self.epsilon, "steps": self.steps_done}
            state = {
                "w1": torch.tensor(snap["w1"], dtype=torch.float32),
                "b1": torch.tensor(snap["b1"], dtype=torch.float32),
                "w2": torch.tensor(snap["w2"], dtype=torch.float32),
                "b2": torch.tensor(snap["b2"], dtype=torch.float32),
                "epsilon": snap["epsilon"],
                "steps": snap["steps"],
            }
            torch.save(state, path)
        except OSError:
            # e.g. ENOSYS on Android shared storage: fall back to JSON.
            self._save_json(path[:-3] + ".json" if path.endswith(".pt") else DQN_MODEL_JSON, snap)
        except ImportError:
            self._save_json(path[:-3] + ".json" if path.endswith(".pt") else DQN_MODEL_JSON, snap)

    def load(self, path=None):
        if path is None:
            if os.path.exists(DQN_MODEL_PT):
                path = DQN_MODEL_PT
                self.model_format = "pt"
            elif os.path.exists(DQN_MODEL_JSON):
                path = DQN_MODEL_JSON
                self.model_format = "json"
            else:
                return False
        elif not os.path.exists(path):
            # R42: per-miner file missing - adopt the legacy shared
            # brain once (migration), then saves go to the per-miner file.
            if os.path.exists(DQN_MODEL_PT):
                path = DQN_MODEL_PT
                self.model_format = "pt"
            elif os.path.exists(DQN_MODEL_JSON):
                path = DQN_MODEL_JSON
                self.model_format = "json"
            else:
                return False
        try:
            if path.endswith(".pt"):
                self._load_pt(path)
            else:
                self._load_json(path)
            self.tw1 = [r[:] for r in self.w1]
            self.tb1 = self.b1[:]
            self.tw2 = [r[:] for r in self.w2]
            self.tb2 = self.b2[:]
            return True
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as e:
            log(f"DQN load error: {e}", "warning", "dqn0")
            return False

    def _load_json(self, path):
        with open(path, "r") as f:
            data = json.load(f)
        self.w1, self.b1, self.w2, self.b2 = data["w1"], data["b1"], data["w2"], data["b2"]
        self.epsilon = data.get("epsilon", 1.0)
        self.steps_done = data.get("steps", 0)

    def _load_pt(self, path):
        import torch
        data = torch.load(path, map_location="cpu", weights_only=False)
        self.w1 = data["w1"].tolist()
        self.b1 = data["b1"].tolist()
        self.w2 = data["w2"].tolist()
        self.b2 = data["b2"].tolist()
        self.epsilon = data.get("epsilon", 1.0)
        self.steps_done = data.get("steps", 0)

def extract_dqn_state(maze, current, goal, ghost, size):
    if not maze or not current or not goal:
        return [0.0] * 40
    x, y, z = current
    gx, gy, gz = goal
    state = []
    for dz in range(-1, 2):
        for dy in range(-1, 2):
            for dx in range(-1, 2):
                nx, ny, nz = x+dx, y+dy, z+dz
                if 0 <= nx < size and 0 <= ny < size and 0 <= nz < size:
                    state.append(1.0 - maze[nz][ny][nx])
                else:
                    state.append(0.0)
    ddx, ddy, ddz = gx - x, gy - y, gz - z
    dist = max(1, abs(ddx) + abs(ddy) + abs(ddz))
    state.extend([ddx / dist, ddy / dist, ddz / dist])
    if ghost:
        gdx, gdy, gdz = ghost[0] - x, ghost[1] - y, ghost[2] - z
        gd = max(1, abs(gdx) + abs(gdy) + abs(gdz))
        state.extend([gdx / gd, gdy / gd, gdz / gd, max(0.0, 1.0 - (abs(gdx)+abs(gdy)+abs(gdz)) / max(1, size))])
    else:
        state.extend([0.0, 0.0, 0.0, 0.0])
    for dx, dy, dz in DIR_OFFSETS:
        nx, ny, nz = x+dx, y+dy, z+dz
        state.append(1.0 if (0 <= nx < size and 0 <= ny < size and 0 <= nz < size and maze[nz][ny][nx] == 0) else 0.0)
    return state

def get_valid_actions(maze, current, size):
    if not maze or not current:
        return list(range(6))
    x, y, z = current
    return [i for i, (dx, dy, dz) in enumerate(DIR_OFFSETS)
            if 0 <= x+dx < size and 0 <= y+dy < size and 0 <= z+dz < size
            and maze[z+dz][y+dy][x+dx] == 0]

def hybrid_move(maze, current, goal, ghost, size, agent, known_walls=None,
                visited_recent=None, forbidden_positions=None):
    if not maze or not current or not goal:
        return -1, None
    if known_walls is None:
        known_walls = set()
    if visited_recent is None:
        visited_recent = set()
    if forbidden_positions is None:
        forbidden_positions = set()

    valid = get_valid_actions(maze, current, size)
    if not valid:
        return -1, None
    if current == goal:
        return -1, None

    # Filter out known walls
    valid_no_walls = [
        idx for idx in valid
        if (current[0] + DIR_OFFSETS[idx][0], current[1] + DIR_OFFSETS[idx][1], current[2] + DIR_OFFSETS[idx][2]) not in known_walls
    ]
    if not valid_no_walls:
        valid_no_walls = valid

    # goal's one step away, take it — unless the goal is forbidden
    # (R63: the max-maze-size cap forbids the goal so a
    # capped miner never catches) and another valid move exists.
    for idx in valid_no_walls:
        dx, dy, dz = DIR_OFFSETS[idx]
        nxt = (current[0]+dx, current[1]+dy, current[2]+dz)
        if nxt == goal:
            if nxt in forbidden_positions and len(valid_no_walls) > 1:
                continue
            return idx, "goal_reach"

    # ghost is nearby, find a way out
    ghost_danger = False
    ghost_dir_away = None
    if ghost:
        gd = abs(current[0] - ghost[0]) + abs(current[1] - ghost[1]) + abs(current[2] - ghost[2])
        if gd <= 2:
            ghost_danger = True
            best_dist = -1
            for idx in valid_no_walls:
                dx, dy, dz = DIR_OFFSETS[idx]
                nxt = (current[0]+dx, current[1]+dy, current[2]+dz)
                if nxt in forbidden_positions and len(valid_no_walls) > 1:
                    continue
                d = bfs_distance(maze, nxt, tuple(ghost), known_walls, max_steps=8)
                if d > best_dist:
                    best_dist = d
                    ghost_dir_away = idx

    # A* handles the ghost avoidance
    path = a_star(maze, current, goal, known_walls, ghost=ghost, max_nodes=10000)
    if path and len(path) > 0:
        next_pos = path[0]
        dx, dy, dz = next_pos[0] - current[0], next_pos[1] - current[1], next_pos[2] - current[2]
        idx = DIR_OFFSET_TO_IDX.get((dx, dy, dz), -1)
        if idx != -1 and idx in valid_no_walls:
            if next_pos not in forbidden_positions or len(valid_no_walls) == 1:
                return idx, "astar"

    # A* gave nothing, try bfs
    path = bfs_explore(maze, current, goal, known_walls, ghost=ghost, max_steps=5000)
    if path and len(path) > 0:
        next_pos = path[0]
        dx, dy, dz = next_pos[0] - current[0], next_pos[1] - current[1], next_pos[2] - current[2]
        idx = DIR_OFFSET_TO_IDX.get((dx, dy, dz), -1)
        if idx != -1 and idx in valid_no_walls:
            if next_pos not in forbidden_positions or len(valid_no_walls) == 1:
                return idx, "bfs"

    # still stuck and ghost is close — run
    if ghost_danger and ghost_dir_away is not None:
        return ghost_dir_away, "ghost_escape"

    # just move closer to the goal
    best_idx = -1
    best_score = -999999
    for idx in valid_no_walls:
        dx, dy, dz = DIR_OFFSETS[idx]
        nxt = (current[0]+dx, current[1]+dy, current[2]+dz)
        dist_to_goal = abs(nxt[0]-goal[0]) + abs(nxt[1]-goal[1]) + abs(nxt[2]-goal[2])
        score = -dist_to_goal
        if nxt in forbidden_positions:
            score -= 100
        if nxt in visited_recent:
            score -= 5
        if score > best_score:
            best_score = score
            best_idx = idx

    if best_idx != -1:
        return best_idx, "heuristic"

    # pick anything that isn't forbidden
    candidates = [i for i in valid_no_walls if (current[0]+DIR_OFFSETS[i][0], current[1]+DIR_OFFSETS[i][1], current[2]+DIR_OFFSETS[i][2]) not in forbidden_positions]
    if candidates:
        return random.choice(candidates), "random"
    if valid_no_walls:
        return random.choice(valid_no_walls), "random_fallback"
    return -1, None

# ═══════════════════════════════════════════════════════════════════════════
# LOOKAHEAD-1  —  exact-ghost lookahead planner with plan commitment.
#
# Why: the node's ghost is a deterministic chaser (one BFS step toward the
# miner per miner move, wall hits included; see _bfs_next_step). So the whole
# future is computable: search over JOINT states (miner, ghost), drop any
# successor where the ghost lands on us, and commit to the resulting path.
# Re-deciding every tick with soft ghost penalties made A* flip between two
# routes (A-B-A-B), which the node punishes with a double-speed ghost.
#
# Ghost step, exactly as the node does it: among the ghost's neighbours (DIR
# order) that are one BFS step closer to the miner, the FIRST one. That needs a
# distance field *from the miner cell*; fields are memoised per target cell.
# Extra CPU buys a bigger node/time budget = deeper, safer plans.
# ═══════════════════════════════════════════════════════════════════════════
class _GhostModel:
    def __init__(self, maze, known_walls=None):
        self.maze = maze
        self.size = len(maze)
        self.kw = known_walls or ()
        self._fields = {}

    def field(self, target):
        f = self._fields.get(target)
        if f is not None:
            return f
        maze, size, kw = self.maze, self.size, self.kw
        f = {target: 0}
        q = deque([target])
        while q:
            cur = q.popleft()
            d = f[cur] + 1
            cx, cy, cz = cur
            for dx, dy, dz in DIR_OFFSETS:
                nx, ny, nz = cx + dx, cy + dy, cz + dz
                if 0 <= nx < size and 0 <= ny < size and 0 <= nz < size:
                    n = (nx, ny, nz)
                    if n not in f and maze[nz][ny][nx] == 0 and n not in kw:
                        f[n] = d
                        q.append(n)
        self._fields[target] = f
        return f

    def step(self, ghost, target):
        """Ghost position after one tick of chasing `target`."""
        if ghost == target:
            return ghost
        f = self.field(target)
        d = f.get(ghost)
        if d is None:
            return ghost
        gx, gy, gz = ghost
        for dx, dy, dz in DIR_OFFSETS:
            n = (gx + dx, gy + dy, gz + dz)
            if f.get(n) == d - 1:
                return n
        return ghost


# A wall hit is never free: the node advances the ghost 1 step for the move plus 3 more when the
# PoW is solved. Plans therefore keep the ghost >= LOOKAHEAD_BUFFER steps behind, so one surprise
# wall hit (stale/hidden wall) cannot hand it a catch. Extra CPU = more nodes to find such plans.
EXPERT_METHODS = frozenset(("look", "astar", "goal_reach", "deep_astar", "smart"))   # exact-planner moves = demonstrations
LOOKAHEAD_BUFFER = 0      # tested: 5-6 cut catches 22-45% but cost 11-21% more moves per goal (net loss once stale maps are fixed)
LOOKAHEAD_BUFFER_W = 1.0


def lookahead_plan(maze, start, goal, ghost, known_walls=None, forbidden=None,
                   max_nodes=4000, max_seconds=0.25):
    """Joint (miner, ghost) A*. Returns (path, states) where path is the list of
    miner cells to the goal and states[i] = (miner, ghost) after i moves, or
    (None, None) if no ghost-safe route was found inside the budget."""
    size = len(maze)
    start, goal = tuple(start), tuple(goal)
    if start == goal or not ghost:
        return None, None
    kw = known_walls or ()
    fb = forbidden or ()
    gm = _GhostModel(maze, kw)
    s0 = (start, tuple(ghost))
    # exact wall-aware distance-to-goal (ignores the ghost): admissible and
    # consistent, and far sharper than Manhattan inside a maze
    hf = gm.field(goal)
    INF_H = 1 << 20
    heap = [(hf.get(start, INF_H), 0, 0, s0)]
    best = {s0: 0}
    came = {}
    tick = 0
    expanded = 0
    t_end = time.perf_counter() + max_seconds
    while heap:
        _, cost, _, state = heapq.heappop(heap)
        if cost > best.get(state, 1 << 30):
            continue
        expanded += 1
        if expanded > max_nodes or (expanded & 63) == 0 and time.perf_counter() > t_end:
            break
        pos, gpos = state
        prev = came[state][0][0] if state in came else None
        cx, cy, cz = pos
        for dx, dy, dz in DIR_OFFSETS:
            n = (cx + dx, cy + dy, cz + dz)
            nx, ny, nz = n
            if not (0 <= nx < size and 0 <= ny < size and 0 <= nz < size):
                continue
            if maze[nz][ny][nx] == 1 or n in kw:
                continue
            if n == goal:                       # node checks the goal first
                states = [state, (n, gpos)]
                cur = state
                while cur in came:
                    cur = came[cur][0]
                    states.append(cur)
                states.reverse()
                return [s[0] for s in states[1:]], states
            if n == gpos:
                continue                        # walked into the ghost
            # R51-SEALRATE-1: enforce the search time budget before
            # every ghost-model step. A step can trigger a cold
            # _GhostModel.field() BFS (O(size^3), ~20-90 ms at size
            # 20, worse at 26), so the old check every 64 expansions
            # let one call run 6-34x past max_seconds (bench: 1.9-3.8 s
            # at size 20, 4.6-16.5 s at size 26 for a 0.48 s budget),
            # blocking the miner event loop and delaying produce_block
            # receipt by seconds. The search still returns the same
            # path when it finishes inside the budget; only the abort
            # point moves earlier, so a call now costs at most
            # max_seconds plus one field BFS. Fallback on abort is the
            # existing A*/BFS chain, unchanged.
            if time.perf_counter() > t_end:
                return None, None
            ng = gm.step(gpos, n)
            if ng == n:
                continue                        # ghost reaches us
            ns = (n, ng)
            nc = cost + 1 + (6 if n in fb else 0) + (2 if n == prev else 0)
            _gap = gm.field(n).get(ng)
            if _gap is not None and _gap < LOOKAHEAD_BUFFER:
                nc += (LOOKAHEAD_BUFFER - _gap) * LOOKAHEAD_BUFFER_W
            if nc < best.get(ns, 1 << 30):
                best[ns] = nc
                came[ns] = (state,)
                tick += 1
                heapq.heappush(heap, (nc + hf.get(n, INF_H), nc, tick, ns))
    return None, None


class PlanFollower:
    """Commits to a lookahead plan and replays it while reality matches the
    prediction (same miner cell AND ghost cell, no new wall on the path).
    Any mismatch (wall hit advanced the ghost, goal moved, resync) -> replan."""

    def __init__(self):
        self.states = []
        self.goal = None
        self.i = 0
        self.replans = 0
        self.reused = 0

    def invalidate(self):
        self.states, self.goal, self.i = [], None, 0

    def next_move(self, maze, current, goal, ghost, known_walls, forbidden,
                  max_nodes, max_seconds):
        """-> (dir_idx, tag) or (-1, None) when no safe plan exists."""
        current, goal = tuple(current), tuple(goal)
        ghost = tuple(ghost) if ghost else None
        if self.goal == goal and self.states:
            for j in range(self.i, min(self.i + 3, len(self.states) - 1)):
                if self.states[j] == (current, ghost):
                    rest = [s[0] for s in self.states[j + 1:]]
                    size = len(maze)
                    ok = all(0 <= c[0] < size and 0 <= c[1] < size and 0 <= c[2] < size
                             and maze[c[2]][c[1]][c[0]] == 0 and c not in (known_walls or ())
                             for c in rest)
                    if ok:
                        nxt = self.states[j + 1][0]
                        idx = DIR_OFFSET_TO_IDX.get((nxt[0]-current[0], nxt[1]-current[1], nxt[2]-current[2]), -1)
                        if idx >= 0:
                            self.i = j + 1
                            self.reused += 1
                            return idx, "look"
                    break
        path, states = lookahead_plan(maze, current, goal, ghost, known_walls, forbidden,
                                      max_nodes, max_seconds)
        if not path:
            self.invalidate()
            return -1, None
        self.states, self.goal, self.i = states, goal, 1
        self.replans += 1
        nxt = path[0]
        idx = DIR_OFFSET_TO_IDX.get((nxt[0]-current[0], nxt[1]-current[1], nxt[2]-current[2]), -1)
        return (idx, "look") if idx >= 0 else (-1, None)


# ═══════════════════════════════════════════════════════════════════════════
# SMART-1 — exact R64 ghost-speed planning + cached goal field.
#
# The old lookahead modelled the ghost at exactly 1 step/move. Since R64
# the node ghost averages 1.0 (size<=14) rising to 1.5/2.0/2.5/3.0/4.0
# steps/move by size (+0.5 veteran), accrued in half-steps per miner move.
# A plan that is "ghost-safe" at 1.0 can walk straight into a catch at
# size 15+. SMART-1 plans against the real schedule, worst-case
# accumulator phase first (the phase is node-side state the miner cannot
# see, so assume the ghost gets its extra half-step as early as possible).
#
# It also stops recomputing A*/BFS fields every move: one BFS distance
# field from the goal per (maze, goal, known-walls) makes the normal
# move an O(1) gradient step on a provably shortest path, and the joint
# (miner, ghost) search only runs when the ghost can actually threaten
# that path. Ghost steps inside the search use early-exit BFS (stop once
# the ghost's neighbourhood is resolved) instead of a full field per
# successor cell, which was the old planner's main cost.
# ═══════════════════════════════════════════════════════════════════════════
def _r64_ghost_half_steps(size, growthcount=0):
    """Node R64 schedule: average ghost steps/move in half-steps."""
    try:
        size = int(size)
    except (TypeError, ValueError):
        return 2
    if size <= 14:
        half = 2
    elif size <= 19:
        half = 3
    elif size <= 26:
        half = 4
    elif size <= 35:
        half = 5
    elif size <= 45:
        half = 6
    else:
        half = 8
    try:
        if int(growthcount or 0) >= 25 and size >= 15:
            half += 1
    except (TypeError, ValueError):
        pass
    return min(half, 8)


def _bfs_field(maze, target, known_walls=None):
    """Exact BFS distance-to-target for every reachable open cell."""
    size = len(maze)
    kw = known_walls or ()
    f = {tuple(target): 0}
    q = deque([tuple(target)])
    while q:
        cx, cy, cz = q.popleft()
        d = f[(cx, cy, cz)] + 1
        for dx, dy, dz in DIR_OFFSETS:
            n = (cx + dx, cy + dy, cz + dz)
            if (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size
                    and n not in f and maze[n[2]][n[1]][n[0]] == 0 and n not in kw):
                f[n] = d
                q.append(n)
    return f


def _bfs_dist_early(maze, start, target, known_walls=None, limit=None):
    """BFS distance start->target, stopping as soon as target is found
    (or the frontier passes `limit`). None when unreachable/too far."""
    start, target = tuple(start), tuple(target)
    if start == target:
        return 0
    size = len(maze)
    kw = known_walls or ()
    seen = {start: 0}
    q = deque([start])
    while q:
        cur = q.popleft()
        d = seen[cur] + 1
        if limit is not None and d > limit:
            return None
        cx, cy, cz = cur
        for dx, dy, dz in DIR_OFFSETS:
            n = (cx + dx, cy + dy, cz + dz)
            if (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size
                    and n not in seen and maze[n[2]][n[1]][n[0]] == 0 and n not in kw):
                if n == target:
                    return d
                seen[n] = d
                q.append(n)
    return None


class _FastGhost:
    """Exact node ghost stepping with early-exit BFS + memoised steps.

    Node rule: advance along a BFS shortest path toward the miner;
    ties broken by DIR_OFFSETS order (first neighbour one step closer).
    """

    def __init__(self, maze, known_walls=None):
        self.maze = maze
        self.size = len(maze)
        self.kw = known_walls or ()
        self._step_cache = {}
        self._dist_cache = {}

    def dist(self, a, b):
        a, b = tuple(a), tuple(b)
        if a == b:
            return 0
        key = (a, b) if a <= b else (b, a)
        d = self._dist_cache.get(key, -1)
        if d == -1:
            d = _bfs_dist_early(self.maze, a, b, self.kw)
            if len(self._dist_cache) < 200000:
                self._dist_cache[key] = d
        return d

    def step(self, ghost, target):
        ghost, target = tuple(ghost), tuple(target)
        if ghost == target:
            return ghost
        key = (ghost, target)
        hit = self._step_cache.get(key)
        if hit is not None:
            return hit
        # BFS from target until ghost and all its open neighbours are
        # resolved; that is all the tie-break needs.
        size, maze, kw = self.size, self.maze, self.kw
        gx, gy, gz = ghost
        need = {ghost}
        for dx, dy, dz in DIR_OFFSETS:
            n = (gx + dx, gy + dy, gz + dz)
            if (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size
                    and maze[n[2]][n[1]][n[0]] == 0 and n not in kw):
                need.add(n)
        f = {target: 0}
        q = deque([target])
        while q and not need.issubset(f):
            cx, cy, cz = q.popleft()
            d = f[(cx, cy, cz)] + 1
            for dx, dy, dz in DIR_OFFSETS:
                n = (cx + dx, cy + dy, cz + dz)
                if (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size
                        and n not in f and maze[n[2]][n[1]][n[0]] == 0 and n not in kw):
                    f[n] = d
                    q.append(n)
        d = f.get(ghost)
        nxt = ghost
        if d:
            for dx, dy, dz in DIR_OFFSETS:
                n = (gx + dx, gy + dy, gz + dz)
                if f.get(n) == d - 1:
                    nxt = n
                    break
        if len(self._step_cache) < 200000:
            self._step_cache[key] = nxt
        return nxt

    def advance(self, ghost, target, steps):
        """Ghost after `steps` steps chasing target; also returns the
        list of cells it passed through (catch check)."""
        g = tuple(ghost)
        path = []
        for _ in range(int(steps)):
            if g == tuple(target):
                break
            g = self.step(g, target)
            path.append(g)
            if g == tuple(target):
                break
        return g, path


def smart_lookahead(maze, start, goal, ghost, half_steps, goal_field,
                    known_walls=None, forbidden=None,
                    max_nodes=20000, max_seconds=0.15):
    """Joint (miner, ghost, accumulator) A* against the real R64 ghost
    speed. Worst-case accumulator phase (acc=1) at the root. Returns
    (path, states) or (None, None). states[i]=(miner,ghost) after i moves."""
    size = len(maze)
    start, goal, ghost = tuple(start), tuple(goal), tuple(ghost)
    if start == goal:
        return None, None
    kw = known_walls or ()
    fb = forbidden or ()
    fg = _FastGhost(maze, kw)
    hf = goal_field
    if start not in hf:
        return None, None
    s0 = (start, ghost, 1)
    heap = [(hf[start], 0, 0, s0)]
    best = {s0: 0}
    came = {}
    tick = 0
    expanded = 0
    t_end = time.perf_counter() + max_seconds
    while heap:
        _, cost, _, state = heapq.heappop(heap)
        if cost > best.get(state, 1 << 30):
            continue
        expanded += 1
        if expanded > max_nodes:
            break
        if (expanded & 31) == 0 and time.perf_counter() > t_end:
            break
        pos, gpos, acc = state
        prev = came[state][0][0] if state in came else None
        steps = (acc + half_steps) // 2
        nacc = (acc + half_steps) % 2
        cx, cy, cz = pos
        for dx, dy, dz in DIR_OFFSETS:
            n = (cx + dx, cy + dy, cz + dz)
            nx, ny, nz = n
            if not (0 <= nx < size and 0 <= ny < size and 0 <= nz < size):
                continue
            if maze[nz][ny][nx] == 1 or n in kw or n not in hf:
                continue
            if n == goal:                       # node checks the goal first
                states = [(n, gpos)]
                cur = state
                while True:
                    states.append((cur[0], cur[1]))
                    if cur not in came:
                        break
                    cur = came[cur][0]
                states.reverse()
                return [s[0] for s in states[1:]], states
            if n == gpos:
                continue                        # walked into the ghost
            if time.perf_counter() > t_end:
                return None, None
            ng, adv = fg.advance(gpos, n, steps)
            if n in adv:
                continue                        # ghost catches us this move
            ns = (n, ng, nacc)
            nc = cost + 1 + (6 if n in fb else 0) + (2 if n == prev else 0)
            if nc < best.get(ns, 1 << 30):
                best[ns] = nc
                came[ns] = (state,)
                tick += 1
                heapq.heappush(heap, (nc + hf[n], nc, tick, ns))
    return None, None


class SmartPlanner:
    """Cached-field shortest path + exact-ghost lookahead when threatened
    + survival move when no safe route exists. One instance per miner."""

    def __init__(self):
        self._maze_ref = None
        self._goal = None
        self._kw_key = None
        self._field = None
        self._fg = None
        self._plan_states = []
        self._plan_goal = None
        self._plan_i = 0
        self.replans = 0
        self.reused = 0
        self.gradient = 0
        self.survival = 0
        self._move_no = 0
        self._no_plan_until = -1

    def invalidate(self):
        self._plan_states, self._plan_goal, self._plan_i = [], None, 0

    def clear_cache(self):
        """Maze cells mutated in place (seals opened/closed): drop field."""
        self.invalidate()
        self._maze_ref = None
        self._field = None
        self._fg = None

    def _ensure_field(self, maze, goal, known_walls):
        kw_key = frozenset(known_walls) if known_walls else frozenset()
        if (self._maze_ref is not maze or self._goal != tuple(goal)
                or self._kw_key != kw_key):
            self._maze_ref = maze
            self._goal = tuple(goal)
            self._kw_key = kw_key
            self._field = _bfs_field(maze, goal, kw_key)
            self._fg = _FastGhost(maze, kw_key)
            self.invalidate()
        return self._field

    def goal_distance(self, maze, current, goal, known_walls=None):
        f = self._ensure_field(maze, goal, known_walls)
        return f.get(tuple(current))

    def next_move(self, maze, current, goal, ghost, size, growthcount=0,
                  known_walls=None, forbidden=None, intensity=0.5):
        """-> (dir_idx, tag); (-1, None) means caller falls back."""
        if not maze or not current or not goal:
            return -1, None
        current, goal = tuple(current), tuple(goal)
        if current == goal:
            return -1, None
        self._move_no += 1
        kw = known_walls or ()
        fb = forbidden or ()
        if goal in fb:
            return -1, None            # capped/sealed goal: classic chain owns it
        field = self._ensure_field(maze, goal, kw)
        d_cur = field.get(current)
        if d_cur is None:
            return -1, None            # unreachable in local map
        half = _r64_ghost_half_steps(size, growthcount)
        ghost = tuple(ghost) if ghost and size > 5 else None

        # Follow a committed plan while reality is at least as safe as
        # predicted (same miner cell, ghost no closer than predicted).
        if ghost and self._plan_goal == goal and self._plan_states:
            for j in range(self._plan_i, min(self._plan_i + 3, len(self._plan_states) - 1)):
                ppos, pghost = self._plan_states[j]
                if ppos != current:
                    continue
                pred_d = self._fg.dist(pghost, current)
                real_d = self._fg.dist(ghost, current)
                nxt = self._plan_states[j + 1][0]
                if (real_d is not None and pred_d is not None and real_d >= pred_d
                        and maze[nxt[2]][nxt[1]][nxt[0]] == 0 and nxt not in kw
                        and (nxt not in fb or nxt == goal)):
                    idx = DIR_OFFSET_TO_IDX.get(
                        (nxt[0] - current[0], nxt[1] - current[1], nxt[2] - current[2]), -1)
                    if idx >= 0:
                        self._plan_i = j + 1
                        self.reused += 1
                        return idx, "smart"
                break
            self.invalidate()

        # Is the ghost a real threat to the shortest path? Compare its
        # BFS distance to us against how fast it closes (half/2 per move).
        threatened = False
        ghost_d = None
        if ghost:
            ghost_d = self._fg.dist(ghost, current)
            if ghost_d is None:
                ghost_d = 10 ** 9
            # Ghost reaches our neighbourhood before we can finish when
            # it is within closing range of the remaining path.
            reach = 8 + (half - 2) * 2
            threatened = ghost_d <= reach

        if threatened and self._move_no < self._no_plan_until and ghost_d > 5:
            threatened = False   # recent search found no safe route; do not re-burn budget every move
        if threatened:
            inten = min(max(float(intensity or 0.0), 0.0), 1.0)
            path, states = smart_lookahead(
                maze, current, goal, ghost, half, field, kw, fb,
                max_nodes=int(4000 + 26000 * inten),
                max_seconds=0.05 + 0.13 * inten)
            if path:
                self._plan_states, self._plan_goal, self._plan_i = states, goal, 1
                self.replans += 1
                nxt = path[0]
                idx = DIR_OFFSET_TO_IDX.get(
                    (nxt[0] - current[0], nxt[1] - current[1], nxt[2] - current[2]), -1)
                if idx >= 0:
                    return idx, "smart"
            self._no_plan_until = self._move_no + 8
            if ghost_d > (1 + half) // 2 + 2:
                threatened = False   # not imminent: keep goal progress on shortest path
            else:
              # No ghost-safe route in budget: survival move — maximise
              # ghost distance after its real advance, then goal progress.
              # Never step somewhere the ghost catches us this move if any
              # alternative exists.
              steps = (1 + half) // 2
              best_idx, best_key = -1, None
              cx, cy, cz = current
              for idx, (dx, dy, dz) in enumerate(DIR_OFFSETS):
                  n = (cx + dx, cy + dy, cz + dz)
                  if not (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size):
                      continue
                  if maze[n[2]][n[1]][n[0]] == 1 or n in kw:
                      continue
                  if n == goal:
                      return idx, "smart"
                  if n == ghost:
                      continue
                  ng, adv = self._fg.advance(ghost, n, steps)
                  caught = n in adv
                  gd_after = self._fg.dist(ng, n)
                  if gd_after is None:
                      gd_after = 999
                  key = (0 if caught else 1, gd_after,
                         -(field.get(n, 9999)), 0 if n in fb else 1)
                  if best_key is None or key > best_key:
                      best_key, best_idx = key, idx
              if best_idx >= 0:
                  self.survival += 1
                  return best_idx, "smart_survival"
              return -1, None

        # Calm: shortest-path gradient step. Among equally short next
        # cells prefer the one farthest from the ghost (free safety,
        # zero extra moves) and avoid forbidden cells.
        best_idx, best_key = -1, None
        cx, cy, cz = current
        for idx, (dx, dy, dz) in enumerate(DIR_OFFSETS):
            n = (cx + dx, cy + dy, cz + dz)
            if not (0 <= n[0] < size and 0 <= n[1] < size and 0 <= n[2] < size):
                continue
            if maze[n[2]][n[1]][n[0]] == 1 or n in kw:
                continue
            dn = field.get(n)
            if dn is None or dn != d_cur - 1:
                continue
            if n in fb and n != goal:
                continue
            gd = (abs(n[0] - ghost[0]) + abs(n[1] - ghost[1]) + abs(n[2] - ghost[2])
                  if ghost else 0)
            key = (gd, -idx)
            if best_key is None or key > best_key:
                best_key, best_idx = key, idx
        if best_idx >= 0:
            self.gradient += 1
            return best_idx, "smart"
        return -1, None



# ═══════════════════════════════════════════════════════════════════════════
# CPU-TARGET-3  —  make the CPU slider actually move the real CPU usage.
#
# Why the old build barely reacted to the slider:
#   * PoW "workers" were THREADS running a pure-Python hash loop. hashlib only
#     drops the GIL on big buffers, so N threads still burn ~1 core total.
#   * DQN training was pure Python, batch 32, 1-4 replays then a 0.25-4s nap.
#   * The governor measured only this process (os.times), so it could never
#     see work moved into child processes.
# What this block adds:
#   * _ComputePool: persistent worker PROCESSES (real multi-core). Used for
#     PoW nonce search and heavy A*/BFS planning. Workers run below normal
#     priority and report cumulative CPU seconds into shared memory so the
#     governor sees the whole process tree (no psutil needed).
#   * D3QNAgent: Dueling + Double DQN in numpy (Adam, Huber, big batches).
#     numpy matmuls release the GIL and BLAS spreads them over cores, so the
#     batch size is a real CPU knob. Falls back to the legacy DQNAgent if
#     numpy is not installed.
#   * deep planning: A* (with forbidden-cell penalties) and BFS with budgets
#     up to 400k nodes, solved off the event loop in worker processes.
# ═══════════════════════════════════════════════════════════════════════════
import multiprocessing as _mp
from concurrent.futures import ProcessPoolExecutor as _ProcPool

_CW_JOB = None      # worker side: shared job-id (cancel signal for PoW losers)
_CW_SLOTS = None    # worker side: shared cumulative CPU seconds, one slot each
_CW_SLOT = -1

POW_POOL_MIN_DIFFICULTY = 16     # below this a solve is ~ms: IPC would cost more
DEEP_PLAN_MAX_NODES = 60_000     # LOOKAHEAD-1: mazes are <=~8k cells; 400k nodes was pure burn


def _lower_priority():
    """Workers must never starve the event loop / websocket: below normal."""
    try:
        if os.name == "nt":
            import ctypes
            k = ctypes.windll.kernel32
            k.SetPriorityClass(k.GetCurrentProcess(), 0x00004000)  # BELOW_NORMAL
        else:
            os.nice(5)
    except Exception:
        pass


def _cw_init(job, slots, counter):
    global _CW_JOB, _CW_SLOTS, _CW_SLOT
    _CW_JOB, _CW_SLOTS = job, slots
    with counter.get_lock():
        _CW_SLOT = counter.value
        counter.value += 1
    _lower_priority()


def _cw_report():
    try:
        if _CW_SLOTS is not None and 0 <= _CW_SLOT < len(_CW_SLOTS):
            _CW_SLOTS[_CW_SLOT] = time.process_time()
    except Exception:
        pass


def _cw_ping(delay):
    time.sleep(delay)
    _cw_report()
    return _CW_SLOT


def _pow_ok(seed, nonce, difficulty) -> bool:
    """Same acceptance test as solve_pow()."""
    try:
        d = int(difficulty)
        digest = hashlib.sha256(f"{seed}{int(nonce)}".encode()).digest()
        return int.from_bytes(digest, 'big') >> (256 - d) == 0
    except (TypeError, ValueError, OverflowError):
        return False


def _cw_pow(seed, difficulty, start, stride, job_id, max_seconds):
    """One PoW worker process: nonces start, start+stride, ... Returns the
    nonce, or None when cancelled (job id changed) or out of time. Hash input
    is byte-identical to solve_pow(): f"{seed}{nonce}"."""
    try:
        d = min(max(int(difficulty), 0), 256)
    except (TypeError, ValueError):
        return None
    base = hashlib.sha256(str(seed).encode())
    shift = 256 - d
    nonce = int(start)
    stride = max(1, int(stride))
    deadline = time.monotonic() + float(max_seconds)
    frm = int.from_bytes
    n = 0
    while True:
        h = base.copy()
        h.update(b"%d" % nonce)
        if frm(h.digest(), 'big') >> shift == 0:
            _cw_report()
            return nonce
        nonce += stride
        n += 1
        if n >= 4096:
            n = 0
            _cw_report()
            try:
                if _CW_JOB is not None and _CW_JOB.value != job_id:
                    return None
            except Exception:
                return None
            if time.monotonic() > deadline:
                return None


def deep_plan_path(maze, start, goal, ghost=None, known_walls=None,
                   forbidden=None, max_nodes=DEEP_PLAN_MAX_NODES):
    """Heavy planner (runs in a worker process). Ghost-aware A* with a large
    node budget and a soft penalty for `forbidden` cells; if A* cannot finish,
    a large BFS that returns the path to the reachable cell closest to goal.
    Returns (path, kind) or (None, None). Pure; unit-testable."""
    kw = set(map(tuple, known_walls)) if known_walls else set()
    fb = set(map(tuple, forbidden)) if forbidden else set()
    start, goal = tuple(start), tuple(goal)
    path = a_star(maze, start, goal, kw, ghost=ghost, max_nodes=int(max_nodes), forbidden=fb)
    if path:
        return path, "astar"
    size = len(maze)
    path = bfs_explore(maze, start, goal, kw, ghost=ghost,
                       max_steps=min(int(max_nodes), max(5000, size ** 3)))
    if path:
        return path, "bfs"
    return None, None


def _cw_plan(maze, start, goal, ghost, known_walls, forbidden, max_nodes):
    t0 = time.process_time()
    try:
        path, kind = deep_plan_path(maze, start, goal, ghost, known_walls, forbidden, max_nodes)
    finally:
        _cw_report()
    if not path:
        return None
    nxt = path[0]
    off = (nxt[0] - start[0], nxt[1] - start[1], nxt[2] - start[2])
    idx = DIR_OFFSET_TO_IDX.get(off, -1)
    if idx < 0:
        return None
    return idx, len(path), kind


class _ComputePool:
    """Persistent worker processes (spawn: Windows-safe). All methods other
    than start()/shutdown() are coroutines or cheap reads; every failure
    degrades to the caller's local fallback instead of raising into the miner."""

    def __init__(self, workers: int):
        self.workers = max(1, int(workers))
        self.ready = False
        self.broken = False
        self._ex = None
        self._job = None
        self._slots = None
        self._job_id = 0

    def start(self):
        ctx = _mp.get_context("spawn")
        self._job = ctx.Value('q', 0)
        self._slots = ctx.Array('d', self.workers + 64, lock=False)
        counter = ctx.Value('i', 0)
        self._ex = _ProcPool(max_workers=self.workers, mp_context=ctx,
                             initializer=_cw_init, initargs=(self._job, self._slots, counter))

    async def warm(self, delay=0.4):
        """Force every worker process to spawn (overlapping sleeps) so the
        first real PoW is not delayed by interpreter start-up."""
        loop = asyncio.get_running_loop()
        try:
            await asyncio.gather(*[loop.run_in_executor(self._ex, _cw_ping, delay)
                                   for _ in range(self.workers)])
            self.ready = True
        except Exception:
            self.broken = True
            self.ready = False

    def usable(self) -> bool:
        return bool(self.ready and not self.broken and self._ex is not None)

    def cpu_seconds(self) -> float:
        """Cumulative CPU seconds of all worker processes (shared memory)."""
        try:
            return float(sum(self._slots[:self.workers + 64])) if self._slots is not None else 0.0
        except Exception:
            return 0.0

    def _next_job(self) -> int:
        self._job_id += 1
        try:
            self._job.value = self._job_id
        except Exception:
            pass
        return self._job_id

    async def pow(self, seed, difficulty, workers, timeout=30.0):
        """Parallel nonce search over `workers` processes. Returns a nonce
        verified in the parent, or -1. Raises only on pool failure (caller
        falls back to the local path)."""
        loop = asyncio.get_running_loop()
        workers = max(1, min(int(workers), self.workers))
        jid = self._next_job()
        futs = [loop.run_in_executor(self._ex, _cw_pow, seed, difficulty, w, workers, jid, timeout)
                for w in range(workers)]
        pending = set(futs)
        try:
            while pending:
                done, pending = await asyncio.wait(pending, timeout=timeout + 1.0,
                                                   return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for f in done:
                    r = f.result()
                    if r is not None and _pow_ok(seed, r, difficulty):
                        return int(r)
            return -1
        except Exception:
            self.broken = True
            raise
        finally:
            self._next_job()            # losers see a new job id and stop
            for f in futs:
                f.cancel()

    async def deep_plan(self, maze, start, goal, ghost, known_walls, forbidden, max_nodes):
        loop = asyncio.get_running_loop()
        try:
            return await loop.run_in_executor(
                self._ex, _cw_plan, maze, tuple(start), tuple(goal),
                tuple(ghost) if ghost else None,
                [tuple(w) for w in known_walls], [tuple(f) for f in forbidden], int(max_nodes))
        except Exception:
            self.broken = True
            return None

    def shutdown(self):
        try:
            if self._ex is not None:
                try:
                    self._ex.shutdown(wait=False, cancel_futures=True)
                except TypeError:                       # Python 3.8: no cancel_futures
                    self._ex.shutdown(wait=False)
        except Exception:
            pass
        self.ready = False


# ─── D3QN (Dueling + Double DQN), numpy ─────────────────────────────────────
D3QN_MODEL_JSON = "d3qn_maze_model.json"


def d3qn_model_path(miner_id):
    # R42: per-miner D3QN model file. Two miners on one device/wallet
    # shared one brain file and one .tmp; the .tmp replace collided
    # (WinError 32) and the two mazes shared one brain. Each miner
    # gets its own file, named by its miner_id.
    return f"d3qn_maze_model_{miner_id}.json"
_NUMPY_CACHE = [None, False]


def _load_numpy(threads=None):
    """Import numpy lazily so BLAS thread caps can be set first. Returns the
    module or None. Caps only apply if numpy was not imported yet."""
    if _NUMPY_CACHE[1]:
        return _NUMPY_CACHE[0]
    if threads:
        for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
                  "VECLIB_MAXIMUM_THREADS", "NUMEXPR_NUM_THREADS"):
            os.environ.setdefault(k, str(int(threads)))
    try:
        import numpy as _np
        _NUMPY_CACHE[0] = _np
    except ImportError:
        _NUMPY_CACHE[0] = None
    _NUMPY_CACHE[1] = True
    return _NUMPY_CACHE[0]


class _NPRing:
    """Fixed-size replay buffer in preallocated arrays: sampling a 4k batch is
    one fancy-index (no per-sample Python work)."""

    def __init__(self, np, cap, sdim):
        self.np, self.cap, self.n, self.pos = np, int(cap), 0, 0
        self.S = np.zeros((self.cap, sdim), np.float32)
        self.S2 = np.zeros((self.cap, sdim), np.float32)
        self.A = np.zeros(self.cap, np.int64)
        self.R = np.zeros(self.cap, np.float32)
        self.D = np.zeros(self.cap, np.float32)
        self.E = np.zeros(self.cap, np.float32)   # 1.0 = demonstration from the exact planner
        self._lock = threading.Lock()

    def append(self, item):
        s, a, r, s2, d = item[:5]
        e = bool(item[5]) if len(item) > 5 else False
        np = self.np
        # Validate BEFORE writing: numpy would silently turn None into NaN, and
        # one NaN sample poisons every later gradient step.
        s = np.asarray(s, dtype=np.float32)
        s2 = np.asarray(s2, dtype=np.float32)
        a = int(a)
        r = float(r)
        if (s.shape != (self.S.shape[1],) or s2.shape != s.shape
                or not np.isfinite(s).all() or not np.isfinite(s2).all()
                or not np.isfinite(r) or not (0 <= a < 1024)):
            raise ValueError("bad replay sample")
        with self._lock:
            i = self.pos
            self.S[i] = s
            self.S2[i] = s2
            self.A[i] = a
            self.R[i] = r
            self.D[i] = 1.0 if d else 0.0
            self.E[i] = 1.0 if e else 0.0
            self.pos = (i + 1) % self.cap
            self.n = min(self.n + 1, self.cap)

    def __len__(self):
        return self.n

    def sample(self, k):
        idx = self.np.random.randint(0, self.n, size=int(k))
        return self.S[idx], self.A[idx], self.R[idx], self.S2[idx], self.D[idx], self.E[idx]


class D3QNAgent:
    """Dueling + Double DQN. Same surface PCMiner uses on DQNAgent:
    memory (len), batch_size, steps_done, epsilon, remember/replay/act/predict/
    save/load. Trunk 40->H1->H2, value head (1) + advantage head (6),
    Q = V + A - mean(A). Double-DQN target (online argmax, target value),
    Huber loss, Adam, global-norm gradient clipping, hard target sync."""
    arch = "d3qn"

    def __init__(self, state_size=40, action_size=6, hidden1=512, hidden2=256,
                 model_format="json", np_mod=None, mem_cap=50000):
        np = np_mod or _load_numpy()
        if np is None:
            raise ImportError("numpy required for D3QNAgent")
        self.np = np
        self.state_size, self.action_size = int(state_size), int(action_size)
        self.h1, self.h2 = int(hidden1), int(hidden2)
        self.model_format = "json"
        self.epsilon, self.epsilon_min, self.epsilon_decay = 1.0, 0.05, 0.9995
        self.gamma, self.lr = 0.95, 5e-4
        self.margin, self.lam = 0.8, 1.0      # DQfD large-margin loss on planner demonstrations
        self.batch_size = 128
        self.min_memory = 32
        self.update_target_every = 200
        self.steps_done = 0
        self.last_loss = 0.0
        self.lock = threading.Lock()
        # R48 FIX 7: serialises whole D3QN saves (write + replace).
        # Distinct from self.lock: that one guards only the
        # in-memory snapshot, so training/moves never stall on
        # the multi-MB JSON dump.
        self._save_lock = threading.Lock()
        self.memory = _NPRing(np, mem_cap, self.state_size)
        self._init_params()

    # -- parameters ---------------------------------------------------------
    def _init_params(self):
        np = self.np
        rng = np.random.default_rng()
        def he(i, o):
            return (rng.standard_normal((i, o)) * (2.0 / i) ** 0.5).astype(np.float32)
        z = lambda n: np.zeros(n, np.float32)
        self.p = {"W1": he(self.state_size, self.h1), "b1": z(self.h1),
                  "W2": he(self.h1, self.h2), "b2": z(self.h2),
                  "Wv": he(self.h2, 1), "bv": z(1),
                  "Wa": he(self.h2, self.action_size), "ba": z(self.action_size)}
        self.tp = {k: v.copy() for k, v in self.p.items()}
        self.m = {k: np.zeros_like(v) for k, v in self.p.items()}
        self.v = {k: np.zeros_like(v) for k, v in self.p.items()}
        self.t = 0

    def _forward(self, x, p):
        np = self.np
        z1 = x @ p["W1"] + p["b1"]
        h1 = np.maximum(z1, 0.0)
        z2 = h1 @ p["W2"] + p["b2"]
        h2 = np.maximum(z2, 0.0)
        v = h2 @ p["Wv"] + p["bv"]
        a = h2 @ p["Wa"] + p["ba"]
        q = v + a - a.mean(axis=1, keepdims=True)
        return q, (x, z1, h1, z2, h2)

    def targets(self, r, s2, d):
        """Double-DQN: action from the ONLINE net, value from the TARGET net."""
        np = self.np
        q_on, _ = self._forward(s2, self.p)
        a_star = np.argmax(q_on, axis=1)
        q_t, _ = self._forward(s2, self.tp)
        nxt = q_t[np.arange(len(a_star)), a_star]
        return r + self.gamma * (1.0 - d) * nxt

    def grads(self, S, A, y, p=None, E=None):
        """Huber-loss gradients w.r.t. every parameter (manual backprop)."""
        np = self.np
        p = p if p is not None else self.p
        q, (x, z1, h1, z2, h2) = self._forward(S, p)
        B = S.shape[0]
        idx = np.arange(B)
        err = q[idx, A] - y
        loss = float(np.mean(np.where(np.abs(err) <= 1.0, 0.5 * err * err, np.abs(err) - 0.5)))
        dq = np.zeros_like(q)
        dq[idx, A] = np.clip(err, -1.0, 1.0) / B
        if E is not None and float(E.sum()) > 0.0:
            # DQfD: for demonstrated actions require Q(s,a_demo) >= Q(s,a) + margin for every
            # other action, so the net genuinely learns the planner's choice, not just returns.
            lm = np.full_like(q, self.margin)
            lm[idx, A] = 0.0
            a_hat = np.argmax(q + lm, axis=1)
            viol = ((E > 0.5) & (a_hat != A)).astype(np.float32)
            coef = self.lam / B
            dq[idx, a_hat] += coef * viol
            dq[idx, A] -= coef * viol
            loss += float(self.lam * np.mean(viol * (q[idx, a_hat] + lm[idx, a_hat] - q[idx, A])))
        dV = dq.sum(axis=1, keepdims=True)
        dA = dq - dq.sum(axis=1, keepdims=True) / self.action_size
        g = {"Wv": h2.T @ dV, "bv": dV.sum(axis=0), "Wa": h2.T @ dA, "ba": dA.sum(axis=0)}
        dh2 = (dV @ p["Wv"].T + dA @ p["Wa"].T) * (z2 > 0)
        g["W2"], g["b2"] = h1.T @ dh2, dh2.sum(axis=0)
        dh1 = (dh2 @ p["W2"].T) * (z1 > 0)
        g["W1"], g["b1"] = x.T @ dh1, dh1.sum(axis=0)
        return g, loss

    # -- agent API ----------------------------------------------------------
    def remember(self, state, action, reward, next_state, done, expert=False):
        try:
            self.memory.append((state, action, reward, next_state, done, expert))
        except (ValueError, TypeError, IndexError):
            pass            # malformed sample: skip, never crash the miner

    def predict(self, state):
        np = self.np
        with self.lock:
            q, _ = self._forward(np.asarray(state, np.float32).reshape(1, -1), self.p)
        return q[0].tolist()

    def act(self, state, valid_actions=None):
        if random.random() < self.epsilon:
            return random.choice(valid_actions) if valid_actions else random.randrange(self.action_size)
        q = self.predict(state)
        pool = valid_actions if valid_actions else range(self.action_size)
        return max(pool, key=lambda a: q[a])

    def replay(self, batch_size=None):
        """One gradient step on `batch_size` samples. Returns True if trained."""
        np = self.np
        if len(self.memory) < self.min_memory:
            return False
        B = max(8, int(batch_size or self.batch_size))
        S, A, R, S2, D, E = self.memory.sample(B)
        with self.lock:
            y = self.targets(R, S2, D)
            g, loss = self.grads(S, A, y, E=E)
            gn = float(np.sqrt(sum(float((v * v).sum()) for v in g.values())))
            scale = 1.0 if gn <= 5.0 or gn != gn else 5.0 / gn
            self.t += 1
            b1c, b2c = 1.0 - 0.9 ** self.t, 1.0 - 0.999 ** self.t
            for k, gv in g.items():
                gv = gv * scale
                self.m[k] = 0.9 * self.m[k] + 0.1 * gv
                self.v[k] = 0.999 * self.v[k] + 0.001 * gv * gv
                self.p[k] -= (self.lr * (self.m[k] / b1c) / (np.sqrt(self.v[k] / b2c) + 1e-8)).astype(np.float32)
            self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)
            self.steps_done += 1
            self.last_loss = loss
            if self.steps_done % self.update_target_every == 0:
                self.tp = {k: v.copy() for k, v in self.p.items()}
        return True

    # -- persistence --------------------------------------------------------
    def save(self, path=None):
        path = path or D3QN_MODEL_JSON
        try:
            with self.lock:
                snap = {"arch": "d3qn", "h1": self.h1, "h2": self.h2,
                        "state_size": self.state_size, "action_size": self.action_size,
                        "epsilon": self.epsilon, "steps": self.steps_done,
                        "p": {k: v.tolist() for k, v in self.p.items()}}
        except (TypeError, ValueError) as e:
            _model_save_failed(self, "D3QN", e)
            return
        # R48 FIX 7: the old code wrote every save to one shared
        # "<path>.tmp" with no save lock and a single os.replace.
        # Two saves at once (train thread every 30 s vs the
        # nav-loop-exit / stop() save) wrote the same tmp while
        # the other replaced it, and a second miner process with
        # the same miner_id did the same; on Windows os.replace
        # then fails with WinError 5 and the save was dropped.
        save_lock = getattr(self, "_save_lock", None)
        if save_lock is None:
            save_lock = self._save_lock = threading.Lock()
        with save_lock:
            try:
                _write_model_json(path, snap)
                _model_save_ok(self)
            except (OSError, TypeError, ValueError) as e:
                _model_save_failed(self, "D3QN", e)

    def load(self, path=None):
        path = path or D3QN_MODEL_JSON
        if not os.path.exists(path) and path != D3QN_MODEL_JSON and os.path.exists(D3QN_MODEL_JSON):
            # R42: per-miner file missing - adopt the legacy shared
            # brain once (migration), then saves go to the per-miner file.
            log(f"D3QN: adopting legacy model {D3QN_MODEL_JSON} for this miner", "info", "dqn0")
            path = D3QN_MODEL_JSON
        if not os.path.exists(path):
            return False
        try:
            with open(path, "r") as f:
                data = json.load(f)
            if (data.get("arch") != "d3qn" or int(data["h1"]) != self.h1 or int(data["h2"]) != self.h2
                    or int(data["state_size"]) != self.state_size
                    or int(data["action_size"]) != self.action_size):
                return False
            np = self.np
            newp = {k: np.asarray(data["p"][k], np.float32) for k in self.p}
            for k in self.p:
                if newp[k].shape != self.p[k].shape:
                    return False
            with self.lock:
                self.p = newp
                self.tp = {k: v.copy() for k, v in newp.items()}
                self.m = {k: np.zeros_like(v) for k, v in newp.items()}
                self.v = {k: np.zeros_like(v) for k, v in newp.items()}
                self.epsilon = float(data.get("epsilon", 1.0))
                self.steps_done = int(data.get("steps", 0))
            return True
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
            log(f"D3QN load error: {e}", "warning", "dqn0")
            return False


def make_agent(model_format="json", threads=None):
    """D3QN when numpy is available, else the legacy pure-Python DQN."""
    np = _load_numpy(threads)
    if np is not None:
        try:
            return D3QNAgent(model_format=model_format, np_mod=np), "D3QN (numpy)"
        except Exception as e:
            log(f"D3QN unavailable ({e}); using legacy DQN", "warning", "dqn0")
    return DQNAgent(model_format=model_format), "legacy DQN (pip install numpy for D3QN + multi-core training)"


class PCMiner:
    def __init__(self, wallet, privkey, miner_id=None, node_url=None, core_suffix="",
                 mazepriv=None, mazepub=None, pqc_pub=None, pqc_priv=None, model_format="json",
                 cpu_percent=None, proc_workers=None, max_maze_size=0, local_gen=True,
                 node_mode="auto"):
        self.wallet = wallet
        self.privkey = privkey
        self.pubkey = pubkey_from_priv(privkey)
        self.pqc_pub = pqc_pub or b""
        self.pqc_priv = pqc_priv or b""
        self.mazepriv = mazepriv
        self.mazepub = mazepub
        self.maze_id = mazepub
        # R63: user-set max maze size (a LOCAL miner choice,
        # NOT a chain rule) and the local-generation toggle.
        self.max_maze_size = int(max_maze_size or 0)
        self.local_gen_enabled = bool(local_gen)
        self._local_gen_stats = {"generated": 0, "matched": 0, "mismatch": 0, "failed": 0}
        if miner_id is None:
            # IDEA5-MAZE-KEY-BINDING-1: stable id derived from the maze key so
            # verifiers can recompute it from the attestation pubkey alone:
            #   PC_ + sha256(pubkey_to_address(mazepub) + "_mcx_miner")[:32]
            # R24: the node derives the expected miner_id from
            # block_signing_pub (the maze key), while still verifying
            # the register signature against the identity pub_key, so
            # a distinct maze key is usable again and gives this
            # miner its own stable id.
            if mazepub:
                digest = hashlib.sha256(f"{pubkey_to_address(mazepub)}_mcx_miner".encode()).hexdigest()[:32].upper()
            else:
                rand = secrets.token_hex(8)
                digest = hashlib.sha256(f"{wallet}_{time.time()}_{rand}".encode()).hexdigest()[:24].upper()
            base_id = f"PC_{digest}"
        else:
            base_id = miner_id
        self.miner_id = f"{base_id}_{core_suffix}" if core_suffix else base_id
        # R15: base id for auto-suffix when this wallet is already mining
        # from another device (node rejects the duplicate miner_id).
        self._base_miner_id = self.miner_id
        self._id_suffix = 1
        self.core_suffix = core_suffix
        # R24: maze_keys list from load_wallet_full(), set by main();
        # None until then - _register_once loads it from disk on demand.
        self._maze_keys = None
        self._ever_registered = False
        self.node_url = node_url
        self._node_candidates = deque()
        # Reconnect bookkeeping. _session_dropped is set when a live
        # session's socket drops, so the next loop iteration refreshes
        # the candidate list (saved node + node_list.py) before
        # reconnecting. _discovery_force_refresh is set when the
        # candidate list is exhausted.
        self._session_dropped = False
        self._discovery_force_refresh = False
        # REROUTE-1: pinned miners are never moved; registry/auto
        # miners re-check the registry and move off a full node.
        self.node_mode = node_mode if node_mode in ("pinned", "registry", "auto") else "auto"
        self._reroute_task = None
        self._reroute_over_streak = 0
        self._reroute_streak_target = None
        self._reroute_last_move = 0.0
        self._rerouted_at = 0.0
        self._reroute_inuse_retries = 0
        self._skip_drop_reroute = False
        self.ws = None
        self.registered = False
        self.balance = 0
        self.running = True

        self.maze = None
        self.size = 0
        self.start = None
        self.current = None
        self.goal = None
        self.ghost = None
        self.block_id = -1
        self.steps = 0
        self.accepted = 0
        self.attempts = 0
        self.round_active = False
        self.difficulty = 1.0

        self.growthcount = 0
        self.movenonce = 0
        self.needs_reinit = False

        self.local_walls = set()
        self._visited_recent = deque(maxlen=15)
        self.session_start_time = time.time()
        self.total_blocks_mined = 0
        self.total_mcx_earned = 0
        self.total_fees_earned = 0
        # BLOCK-CONFIRM-1: total_blocks_mined counts node-CONFIRMED blocks
        # only. _pending_block holds the latest submission awaiting a
        # block_height_update past its id (reconciled by balance growth);
        # total_blocks_submitted counts sends (diagnostic, never presented
        # as mined).
        self._pending_block = None
        self.total_blocks_submitted = 0
        self.total_goals_reached = 0
        self.total_accepted_moves = 0
        self.total_attempted_moves = 0
        self.total_walls_solved = 0
        self._m_events = deque()
        self._m_started = None
        self.initial_balance = None
        self.status_report_task = None
        self._last_logged_block = None
        self._pos_history = deque(maxlen=8)
        self._plan = PlanFollower()      # LOOKAHEAD-1
        self._smart = SmartPlanner()     # SMART-1
        self._osc_events = deque(maxlen=8)   # MAPFIX-1
        # SEAL-1: the node REPORTS sealed/opened walls but (per its process_move) validates moves and
        # steers the ghost on the static maze. Mode is learned by one probe: None=unknown,
        # 'cosmetic'=seals/opens are not enforced (ignore them), 'enforced'=they are real walls.
        self._seal_mode = None
        self.sealed_cells = set()
        self._probe_cell = None
        self._maze_root = None
        self._mut_epoch = None      # MUT-13800: None = V1 / no mutation
        self._mut_entropy_height = 0
        self._mut_applied_key = None
        self._mut_base_flat = None  # drawn base maze, flat bytes
        self._mut_base_size = 0
        self._mut_seed = None       # maze seed bytes for MCXMUTV1
        self._agree = deque(maxlen=300)      # TRAIN-2: net-vs-planner agreement on real moves
        self._synth_cache = None
        self._synth_total = 0
        self._unreach_ticks = 0
        self._last_map_recover = 0.0
        self._oscillation_detected = 0
        self._random_move_cooldown = 0
        self._last_oscillation_log = 0.0
        self._stuck_counter = 0
        # MINER-PACE-1: adaptive pacing state (see PACE_* constants).
        self._pace_backoff = 1.0
        self._pace_window = deque(maxlen=PACE_BUDGET + 200)
        self._pace_walls = deque(maxlen=PACE_WALL_WINDOW)
        self._pace_last_log = 0.0
        self._pace_last_rl_log = 0.0
        # TUNNEL-PARITY-2: wall-clock time of the last observed node
        # rate-limit (429) response; 0.0 means none ever observed. The
        # CPU governor consults this before ever mentioning rate limits.
        self._rate_limited_seen_at = 0.0
        # GIVE-CHECK: background draw task + slow_down log throttle.
        self._draw_task = None
        self._gc_slow_last_log = 0.0

        # CPU-TARGET-3: numpy D3QN when available (BLAS threads sized from the
        # CPU target; one core stays free below 95% so the websocket loop
        # keeps its latency), else the legacy pure-Python DQN.
        try:
            _nc = int(os.cpu_count() or 4)
        except (TypeError, ValueError):
            _nc = 4
        _tgt = _clamp_cpu_percent(cpu_percent if cpu_percent is not None else 50)
        self.dqn, self._agent_desc = make_agent(model_format, threads=(_nc if _tgt >= 95 else max(1, _nc - 1)))
        self.dqn.load(self._dqn_model_path())
        self._dqn_model_id = self.miner_id

        self.nav_task = None
        self._recovery_task = None  # R35 M2: reconnect task (never the nav task itself)
        self.pending_ack = None
        self.heartbeat_task = None
        self.balance_task = None
        self.keepalive_task = None
        self.reconn_attempts = 0
        self.start_time = 0.0
        self.last_move_duration = 0.0
        self.pow_pending = False
        self._pow_pending_since = 0.0  # R35 M1: when pow_pending was set (wedge guard)
        self.last_ping = 0.0
        self.last_message_time = time.time()
        self._last_sync_time = 0.0
        self._consecutive_wall_hits = 0
        self._sync_event = asyncio.Event()
        # POLISH: state sync fail-fast + backoff (M3), throttled
        # Node-error log (M2), reconnect backoff (M4).
        self._sync_waiting = False
        self._sync_error = None
        self._sync_failures = 0
        # R49-SYNC-RECOVERY: consecutive state-sync TIMEOUTS only.
        # Reset on any success and on any refusal (a refusal is
        # a reply, so the channel is alive). Reaching
        # SYNC_MAX_CONSECUTIVE_TIMEOUTS forces a reconnect.
        self._sync_consec_timeouts = 0
        self._node_err_last_log = 0.0
        self._backoff_n = 0
        self._nav_start_time = 0.0
        self._last_move_time = 0.0
        self.prev_state = None
        self.prev_action = None
        self._train_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ai")
        self._pqc_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="pqc")
        self._sign_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sign")
        # SIGN-LATENCY-1: genius miners sign late (13-33s+) not because
        # ECDSA is slow (0.6ms) but because the sign thread/event loop
        # starve behind GIL-busy train/PoW/planner threads, multiplied
        # when many miner processes share one machine (each defaults to
        # cpu 50% of ALL cores). A 1ms switch interval bounds GIL waits
        # for the latency-critical sign path (measured: executor sign
        # median 631ms/max 1.5s under 12 GIL threads -> inline+1ms
        # median 28ms/max 82ms). Mining/growth unchanged.
        try:
            sys.setswitchinterval(0.001)
        except Exception:
            pass
        self._signed_block_cache = {}  # (block_id, hash) -> payload str
        self._signing_block_ids = set()
        self._train_task = None
        # CPU-TARGET-1: user-set CPU budget out of 100%. The governor
        # (_cpu_governor_loop) measures real process usage and scales USEFUL
        # work to approach it: PoW solver parallelism + DQN training
        # intensity. It never burns CPU for its own sake and never touches
        # the network pace budget (rate limits are enforced separately).
        try:
            _cores = int(os.cpu_count() or 4)
        except (TypeError, ValueError):
            _cores = 4
        self._cpu_cores = max(1, _cores)
        self._cpu_max_pow = max(1, min(8, self._cpu_cores - 1))
        self._pow_executor = ThreadPoolExecutor(max_workers=self._cpu_max_pow,
                                                thread_name_prefix="pow")
        # CPU-TARGET-3: worker processes (GIL bypass). proc_workers: None=auto
        # (cores-1 when >=3 cores), 0=off, N>=1=forced.
        if proc_workers is None:
            _auto = max(1, min(8, self._cpu_cores - 1))  # MINER-CACHE-1: x32 procs starved maze gen/nav
            _pw = _auto if _auto >= 2 else 0
        else:
            _pw = max(0, int(proc_workers))
        self._pool = _ComputePool(_pw) if _pw >= 1 else None
        self._pool_task = None
        self._cpu_below_key = None
        self._cpu_below_at = 0.0
        if self._pool is not None:
            self._cpu_max_pow = max(self._cpu_max_pow, min(8, self._pool.workers))
        self.cpu_percent = _clamp_cpu_percent(
            cpu_percent if cpu_percent is not None else 50)
        self._cpu_intensity = 0.5
        self._cpu_last = None
        self._cpu_last_log = 0.0
        self._cpu_actual = 0.0
        self._cpu_task = None

    def _reconnect_delay(self):
        # POLISH-4: exponential backoff with jitter for reconnect /
        # register retries: 5 s, 10 s, 20 s, 40 s, 60 s cap, + up
        # to 2 s jitter. Resets to 5 s on a successful registration
        # (in register()), so a miner that mined fine for hours
        # reconnects fast after one drop instead of hammering the
        # node every 1 s / 10 s in lockstep with every other miner.
        n = getattr(self, "_backoff_n", 0)
        base = min(5.0 * (2 ** n), 60.0)
        self._backoff_n = n + 1
        return base + random.uniform(0, 2.0)

    def _reg_busy_wait_s(self, data):
        # REG-BUSY-1: honour the node's retry_after_ms (old nodes
        # send it only on slow_down; new nodes also on the error).
        try:
            ms = float((data or {}).get("retry_after_ms") or 0)
        except Exception:
            ms = 0
        if ms <= 0:
            ms = float(getattr(self, "_reg_retry_after_ms", 0) or 5000)
        return max(1.0, min(ms / 1000.0, 60.0))

    async def connect(self, url=None):
        if url is None:
            url = self.node_url
        if not url:
            log(f"No node URL to connect to", "error", "net0")
            return False
        try:
            # R40-1: a previous socket may still be open (a failed
            # registration left it behind). Close it before opening
            # a new one, or the node keeps the old socket in
            # miner_websockets[miner_id] and rejects the re-register
            # as a duplicate. Bounded so a hung close cannot stall
            # the reconnect; close() sends the frame first.
            if self.ws is not None:
                try:
                    await asyncio.wait_for(self.ws.close(), timeout=5)
                except Exception:
                    pass
                self.ws = None
            start = time.time()
            self.ws = await websockets.connect(url, ping_interval=20, ping_timeout=60,
                                                open_timeout=30, close_timeout=20, max_size=2**24)
            self.node_url = url
            self.reconn_attempts = 0
            # AUTH-RACE-1: fresh socket is unauthenticated. Stale
            # registered/round_active let keepalive restart nav and
            # send pre-auth moves during memory challenge.
            self.registered = False
            self.round_active = False
            self._stop_navigate("connect")
            log(f"{_c(GRN, 'Connected')} to {_c(CYN, url)} (miner {self.miner_id[-8:]})", "info", "net0")
            self.last_ping = (time.time() - start) * 1000
            return True
        except Exception as e:
            log(f"{_c(RED, 'Connect failed')} for {self.miner_id[-8:]}: {e}", "error", "net0")
            return False

    def _stop_navigate(self, why: str):
        # RECONNECT-RACE-1: the navigate loop owns move sends/recvs on
        # self.ws. A stale loop racing a fresh socket breaks registration
        # (pre-auth moves rejected; recv stealing) and double-drives moves.
        # Stop it before any (re)connect/(re)register/disconnect; the
        # maze_init handler restarts exactly one loop after auth.
        try:
            _nt = getattr(self, "nav_task", None)
            if _nt is not None and not _nt.done():
                _nt.cancel()
        except Exception:
            pass

    async def disconnect(self):
        self._stop_navigate("disconnect")
        if self.ws:
            try:
                await self.ws.close()
            except (websockets.exceptions.ConnectionClosed, OSError):
                pass
            self.ws = None

    def _dqn_model_path(self):
        # R42: the model file follows the CURRENT miner_id, so a miner
        # that falls back to _genius_2 gets its own brain, not miner 1's.
        if isinstance(self.dqn, D3QNAgent):
            return d3qn_model_path(self.miner_id)
        if getattr(self.dqn, "model_format", "json") == "pt":
            return dqn_model_path(self.miner_id, "pt")
        return dqn_model_path(self.miner_id, "json")

    def _reload_dqn_for_current_id(self):
        # R42: the miner_id can change at registration (duplicate ->
        # _genius_2) after the agent was constructed and loaded with the
        # base id. Reload the brain for the CURRENT id so this miner
        # never trains on another miner's brain. No-op when the id
        # did not change (the common single-miner case).
        if getattr(self, "_dqn_model_id", None) == self.miner_id:
            return
        self.dqn.load(self._dqn_model_path())
        self._dqn_model_id = self.miner_id

    def _bump_miner_id(self):
        # R15: the node rejected this miner_id as already connected from
        # another device. Retry with a distinct id so this instance gets
        # its own maze (R14) instead of displacing the other miner.
        self._id_suffix += 1
        self.miner_id = f"{self._base_miner_id}_{self._id_suffix}"
        log(f"Miner ID already connected - retrying as {self.miner_id}", "warning", "net0")

    async def register(self):
        # R50 (recovery-identity): do NOT reset to the base id on a
        # reconnect. A plain reconnect mints no new suffix, so keeping
        # the current (possibly suffixed) id cannot climb; the suffix
        # only grows on a genuine "already connected" bump in
        # _bump_miner_id. Resetting abandons the suffixed identity
        # and its maze, and collides with a live base holder if one
        # exists. (R17's climb concern is answered by the bump path,
        # not by the reset.)
        self.registered = False
        self.round_active = False
        self._stop_navigate("register")
        # POLISH-5: retry the base id once before bumping to _2.
        # The node rejects a re-register as "already connected"
        # while its old socket for this id is still in
        # miner_websockets (the close races the re-register); a
        # 2 s retry lands after the node's cleanup and keeps the
        # base id (and its maze). Only the base id is retried —
        # a suffixed id bumps at once, and a genuine second device
        # still gets _2 after one retry. A successful registration
        # resets the reconnect backoff (POLISH-4).
        # REROUTE-1: right after a voluntary move the old node may
        # still hold this miner_id briefly; retry the same id (same
        # maze) longer instead of bumping to a fresh identity/maze.
        _recent_reroute = (time.time() - getattr(self, "_rerouted_at", 0.0)) < 300.0
        _max_attempts = 5 if _recent_reroute else 2
        for _attempt in range(_max_attempts):
            _ok, _already = await self._register_once()
            if _ok:
                self._backoff_n = 0
                self._reroute_inuse_retries = 0
                return True
            if not _already or _attempt == _max_attempts - 1 or self.miner_id != self._base_miner_id:
                break
            _wait = 2 if _attempt == 0 else min(15, 5 * _attempt)
            log(f"miner_id {self.miner_id[-8:]} still held by a stale socket — retrying base id after {_wait} s", "warning", "net0")
            await asyncio.sleep(_wait)
        if _already:
            self._bump_miner_id()
        return False

    async def _register_once(self):
        # One registration attempt. Returns (ok, already_connected):
        # already_connected is True only when the node rejected this
        # id as live on another socket — the case register() retries
        # once before bumping. All other failures return False, False.
        ts = int(time.time())
        sig = sign_message(self.privkey, f"{self.miner_id}{self.wallet}{ts}")
        payload = {
            "type": "register", "miner_id": self.miner_id, "wallet": self.wallet,
            "public_key": self.pubkey, "signature": sig, "timestamp": ts,
            "miner_type": "pc", "maze_id": self.maze_id,
            # IDEA5-MAZE-KEY-BINDING-1: blocks are signed with the maze key, so
            # register the maze pub as the block-signing key (the identity pub
            # stays in public_key for the register signature / wallet binding).
            "block_signing_pub": self.mazepub,
            "pqc_pub": self.pqc_pub.hex() if self.pqc_pub else "",
        }
        try:
            await self.ws.send(json.dumps(payload))
            data = None
            t0 = time.time()
            while time.time() - t0 < 30:
                try:
                    raw = await asyncio.wait_for(self.ws.recv(), timeout=30 - (time.time() - t0))
                except asyncio.TimeoutError:
                    # R24: bare asyncio.TimeoutError has an empty str(),
                    # which logged as a bare "Registration error: ".
                    raise TimeoutError("no registration response within 30s")
                cand = json.loads(raw)
                ct = cand.get("type", "")
                if ct in ("memory_challenge_request", "registered", "registration_failed"):
                    data = cand
                    break
                elif ct == "maze_init":
                    data = cand
                    break
                elif ct == "draw_challenge":
                    # GIVE-CHECK: answer inline (size 5, executor)
                    # and keep waiting for the registration reply.
                    await self._handle_draw_challenge(cand)
                    continue
                elif ct == "slow_down":
                    self._reg_retry_after_ms = cand.get("retry_after_ms")
                    continue
                elif ct == "error" and "registration busy" in str(cand.get("message") or "").lower():
                    _w = self._reg_busy_wait_s(cand) + random.uniform(0, 2.0)
                    log(f"Registration busy on node — waiting {_w:.0f}s before retry (not a failure)", "warning", "net0")
                    self._reg_busy = True
                    await asyncio.sleep(_w)
                    return False, False
                else:
                    continue
            if data is None:
                raise TimeoutError("no registration response within 30s")
        except Exception as e:
            log(f"{_c(RED, 'Registration error')} for {self.miner_id[-8:]}: {e}", "error", "net0")
            return False, False

        if data.get("type") == "maze_init":
            self.registered = True
            log(f"{_c(GRN, 'Registered')} (maze init received during registration)", "info", "sys0")
            await self.handle_message(data)
            asyncio.create_task(self.fetch_balance())
            self._ever_registered = True
            return True, False

        if data.get("type") == "registered":
            self.registered = True
            self.balance = data.get("confirmed_balance", 0)
            self.difficulty = data.get("difficulty", 1.0)
            log(f"{_c(GRN, 'Registered')} {self.miner_id[-8:]}  Balance: {_c(YLW, str(self.balance//1_000_000)+' MCX | '+format_m_rate(self.m_rate()))}  Diff: {_c(CYN, str(self.difficulty))}", "info", "sys0")
            asyncio.create_task(self.fetch_balance())
            self._ever_registered = True
            return True, False

        if data.get("type") == "registration_failed":
            err = data.get("error", "unknown")
            _already = "already connected" in str(err).lower()
            log(f"{_c(RED, 'Registration REJECTED by node')}: {err}", "error", "net0")
            return False, _already

        if data.get("type") == "memory_challenge_request":
            seed = base64.b64decode(data["seed"])
            mem_size = min(int(data.get("memory_size", 8 * 1024 * 1024)), 64 * 1024 * 1024)
            log(f"{_c(YLW, 'Memory challenge')} ({mem_size//1024//1024} MB)...", "info", "sys0")
            h = hashlib.sha256()
            counter = 0
            while h.digest_size * counter < mem_size:
                h.update(hashlib.sha256(seed + counter.to_bytes(8, "big")).digest())
                counter += 1
            commitment = h.digest()
            await self.ws.send(json.dumps({
                "type": "memory_challenge_response", "miner_id": self.miner_id,
                "seed": data["seed"], "commitment": base64.b64encode(commitment).decode()
            }))
            # R40-2: the node generates the maze after "registered"; a
            # cold grown maze takes ~174 s at size 22 (R30) and >51 s
            # was seen live for size 15 on a contended node. 60 s is
            # too short - the miner times out while the node is still
            # generating. Wait long enough for a cold grown maze.
            deadline_loop = time.time() + 240
            # R51-MINERSTOP-2: slice the wait so a channel that
            # answers NOTHING after the challenge is abandoned
            # promptly on a re-registration (a warm maze_init
            # follows "registered" in seconds; 30 s of total
            # silence means the node is not answering at all --
            # the flood's 1011 wall, where the miner otherwise
            # burned ~100 s per attempt on the websockets ping
            # timeout). ANY message disarms the abort for this
            # registration: a cold grown maze legitimately takes
            # 105-174 s AFTER "registered" arrives (R40-2), so
            # once "registered" (or anything) has arrived the
            # full 240 s maze_init wait governs. First
            # registrations keep the full 240 s in any case.
            _reg_silent_since = time.time()
            _reg_got_reply = False
            while time.time() < deadline_loop:
                try:
                    raw = await asyncio.wait_for(
                        self.ws.recv(),
                        timeout=min(30.0, deadline_loop - time.time()))
                except asyncio.TimeoutError:
                    if (getattr(self, "_ever_registered", False)
                            and not _reg_got_reply
                            and time.time() - _reg_silent_since >= 30.0):
                        log(f"{_c(RED, 'Registration stalled after challenge')}: no reply in 30 s -- retrying", "error", "net0")
                        return False, False
                    if time.time() >= deadline_loop:
                        log(f"{_c(RED, 'Registration timed out after challenge')}", "error", "net0")
                        return False, False
                    continue
                except (websockets.exceptions.ConnectionClosed, OSError) as e:
                    # R30: the node may close the WS while it generates a grown
                    # maze for MAZE_INIT (cold, ~174 s at size 22, past the 60 s
                    # inactivity cleanup). Without this the close kills the miner;
                    # return False so run() retries (the maze is warm then).
                    log(f"{_c(RED, 'Registration connection closed after challenge')}: {e}", "error", "net0")
                    return False, False
                _reg_got_reply = True
                final_data = json.loads(raw)
                ft = final_data.get("type")
                if ft == "maze_init":
                    self.registered = True
                    log(f"{_c(GRN, 'Registered')} (in round, maze init received)", "info", "sys0")
                    await self.handle_message(final_data)
                    asyncio.create_task(self.fetch_balance())
                    self._ever_registered = True
                    return True, False
                elif ft == "draw_challenge":
                    # GIVE-CHECK: draw locally and reply, then keep
                    # waiting for maze_init -- never stall registration.
                    await self._handle_draw_challenge(final_data)
                elif ft == "draw_result":
                    log(f"[GIVE-CHECK] draw {'PASS' if final_data.get('accepted') else 'FAIL'} ({final_data.get('reason')})", "info", "net0")
                elif ft == "slow_down":
                    # REG-BUSY-1: a queued registration is alive, not
                    # a rate limit -- extend the maze_init deadline
                    # and wait; never pace moves for it, never error.
                    self._reg_retry_after_ms = final_data.get("retry_after_ms")
                    if final_data.get("queued"):
                        deadline_loop = max(deadline_loop, time.time() + 120)
                        _now = time.time()
                        if _now - getattr(self, "_reg_queue_last_log", 0.0) >= 30.0:
                            self._reg_queue_last_log = _now
                            log(f"Registration queued on node (waiting={final_data.get('waiting')}) — holding for maze_init", "info", "net0")
                    else:
                        log(f"[GIVE-CHECK] node slow_down: {final_data.get('message')} retry_after_ms={final_data.get('retry_after_ms')}", "warning", "net0")
                elif ft == "registered":
                    self.registered = True
                    self.balance = final_data.get("confirmed_balance", 0)
                    self.difficulty = final_data.get("difficulty", 1.0)
                    log(f"{_c(GRN, 'Registered')}  Balance: {_c(YLW, str(self.balance//1_000_000)+' MCX | '+format_m_rate(self.m_rate()))}", "info", "sys0")
                    asyncio.create_task(self.fetch_balance())
                elif ft == "registration_failed":
                    _err = final_data.get("error", "")
                    _already = "already connected" in str(_err).lower()
                    log(f"{_c(RED, 'Registration failed after challenge')}", "error", "net0")
                    return False, _already
                elif ft == "error":
                    _err_msg = str(final_data.get("message") or final_data.get("error") or "")
                    if "registration busy" in _err_msg.lower():
                        _w = self._reg_busy_wait_s(final_data) + random.uniform(0, 2.0)
                        log(f"Registration busy on node — waiting {_w:.0f}s before retry (not a failure)", "warning", "net0")
                        self._reg_busy = True
                        await asyncio.sleep(_w)
                        return False, False
                    if "Maze already in use" in _err_msg and \
                            (time.time() - getattr(self, "_rerouted_at", 0.0)) < 300.0 and \
                            getattr(self, "_reroute_inuse_retries", 0) < 4:
                        # REROUTE-1: we just moved nodes with this
                        # same maze key; the old session may not have
                        # expired on the new node's view yet. Wait and
                        # retry the SAME key (same maze/growth) before
                        # the rotate-to-fresh-maze path below.
                        self._reroute_inuse_retries += 1
                        log(f"Maze already in use right after reroute — waiting 15 s and retrying same maze key ({self._reroute_inuse_retries}/4)", "warning", "net0")
                        await asyncio.sleep(15)
                        return await self._register_once()
                    if "Maze already in use" in _err_msg:
                        # R24: this maze key is already owned by a
                        # different connected miner on this wallet.
                        # Retrying with the same key would fail
                        # forever, so mint a fresh distinct maze
                        # keypair (persisted BEFORE re-registering,
                        # so a crash cannot lose it), re-derive the
                        # miner_id from the new maze pub, and
                        # register again with the new key.
                        log(f"{_c(YLW, 'Maze already in use by another miner')} - generating a new maze key and re-registering", "warning", "net0")
                        _maze_keys = getattr(self, "_maze_keys", None)
                        if _maze_keys is None:
                            try:
                                _maze_keys = load_wallet_full()[2]
                            except Exception:
                                _maze_keys = []
                            self._maze_keys = _maze_keys
                        _mp, _mz = new_maze_key(_maze_keys)
                        self.mazepriv = _mp
                        self.mazepub = _mz
                        self.maze_id = _mz
                        self.registered = False
                        _digest = hashlib.sha256(f"{pubkey_to_address(_mz)}_mcx_miner".encode()).hexdigest()[:32].upper()
                        _base = f"PC_{_digest}"
                        _suffix = getattr(self, "core_suffix", "")
                        self.miner_id = f"{_base}_{_suffix}" if _suffix else _base
                        self._base_miner_id = self.miner_id
                        self._id_suffix = 1
                        self._ever_registered = False
                        return await self._register_once()
                    _em = str(final_data.get('message') or '')
                    if final_data.get('code') in ('auth_pending','auth_required') or 'Not authenticated as miner' in _em:
                        # AUTH-RACE-1: stale nav/heartbeat pre-auth send
                        # interleaved before registered; challenge still
                        # valid, keep waiting instead of failing register.
                        log("Pre-auth send rejected during registration — waiting for registered", "warning", "net0")
                        continue
                    log(f"{_c(RED, 'NODE ERROR')}: {final_data.get('message')}", "error", "net0")
                    return False, False
            log(f"{_c(RED, 'Registration failed')}: no maze_init after registered", "error", "net0")
            return False, False
        log(f"{_c(RED, 'Unexpected registration response')}", "error", "net0")
        return False, False

    def _note_accepted_m(self):
        now = time.time()
        if self._m_started is None:
            self._m_started = now
        self._m_events.append((now, max(0, int(self.size or 0)) ** 2))
        while self._m_events and now - self._m_events[0][0] >= 60:
            self._m_events.popleft()

    def m_rate(self):
        now = time.time()
        while self._m_events and now - self._m_events[0][0] >= 60:
            self._m_events.popleft()
        if not self._m_events:
            self._m_started = None
            return 0.0
        elapsed = now - (self._m_started if self._m_started is not None else self._m_events[0][0])
        seconds = min(60.0, max(1.0, elapsed))
        return sum(weight for _, weight in self._m_events) / seconds

    async def fetch_balance(self):
        if self.ws and self.registered:
            try:
                await self.ws.send(json.dumps({"type": "get_balance", "wallet": self.wallet}))
            except (websockets.exceptions.ConnectionClosed, OSError):
                pass

    async def balance_fetch_loop(self):
        while self.running:
            await asyncio.sleep(BALANCE_FETCH_INTERVAL)
            if self.registered and self.ws:
                await self.fetch_balance()

    async def request_state_sync(self, force=False):
        if self.ws is None or not self.registered:
            return
        if force:
            # OOB-SHRINK-1: node shrank/relocated us (tick ghost catch
            # sends no notice); local sealed cells are from the OLD maze
            # and must not block the only repair (state sync) forever.
            self.sealed_cells = set()
            self.local_walls = set()
        elif self._seal_sync_unsafe():
            return
        now = time.time()
        if not force and now - self._last_sync_time < STATE_SYNC_COOLDOWN:
            return
        self._last_sync_time = now
        try:
            await self.ws.send(json.dumps({"type": "get_maze_state", "miner_id": self.miner_id, "maze_id": self.maze_id}))
        except (websockets.exceptions.ConnectionClosed, OSError):
            pass

    async def _request_state_sync_wait(self, force=False):
        if self.ws is None or not self.registered:
            return
        if force:
            self.sealed_cells = set()
            self.local_walls = set()
        elif self._seal_sync_unsafe():
            # SEAL-SYNC-LOG-1: a skipped sync used to be silent, which hid
            # the nonce wedge (desync + sealed cell -> sync skipped forever).
            # Log it; the nonce itself is now repaired by NONCE-DESYNC-1.
            log("State sync skipped (standing on sealed cell) -- nonce already adopted from rejection", "warning", "pog0")
            return
        self._sync_event.clear()
        self._sync_error = None
        self._sync_waiting = True
        try:
            self._last_sync_time = time.time()
            await self.ws.send(json.dumps({"type": "get_maze_state", "miner_id": self.miner_id, "maze_id": self.maze_id}))
            # R35 M5: a reply dropped on a live connection used to burn
            # the whole MOVE_TIMEOUT (30 s) before the miner retried,
            # then a backoff -- 37-40 s to the next accepted move.
            # Re-send get_maze_state every SYNC_RESEND_INTERVAL while
            # the reply is outstanding, instead. A reply normally
            # arrives in well under 1 s, so 5 s adds no traffic in
            # the common case; it also covers a lost REQUEST, not
            # just a lost reply. The total wait is still exactly
            # MOVE_TIMEOUT, so the TimeoutError handler below (log +
            # backoff) still fires on a genuinely dead node.
            _sync_deadline = time.time() + MOVE_TIMEOUT
            while True:
                _remaining = _sync_deadline - time.time()
                if _remaining <= 0:
                    raise asyncio.TimeoutError()
                try:
                    await asyncio.wait_for(self._sync_event.wait(), timeout=min(SYNC_RESEND_INTERVAL, _remaining))
                    break
                except asyncio.TimeoutError:
                    if time.time() >= _sync_deadline:
                        raise
                    if self.ws is None or not self.registered:
                        raise asyncio.TimeoutError()
                    try:
                        self._last_sync_time = time.time()
                        await self.ws.send(json.dumps({"type": "get_maze_state", "miner_id": self.miner_id, "maze_id": self.maze_id}))
                    except (websockets.exceptions.ConnectionClosed, OSError):
                        raise asyncio.TimeoutError()
                    log("State sync still waiting -- re-sent get_maze_state", "warning", "net0")
            if self._sync_error:
                # POLISH-3: the node refused the sync — fail fast
                # instead of waiting the full 15 s, then back off
                # (1 s, 2 s, 4 s, 8 s cap + jitter).
                self._sync_failures = getattr(self, "_sync_failures", 0) + 1
                # R49-SYNC-RECOVERY: a refusal IS a reply -- the
                # channel is alive, so it does not count toward
                # the dead-channel consecutive-timeout bound.
                self._sync_consec_timeouts = 0
                log(f"State sync refused for {self.miner_id[-8:]}: {self._sync_error} — backing off", "warning", "net0")
                await asyncio.sleep(min(1.0 * (2 ** min(self._sync_failures, 3)), 8.0) + random.uniform(0, 0.5))
                return
            self._sync_failures = 0
            self._sync_consec_timeouts = 0
        except asyncio.TimeoutError:
            self._sync_failures = getattr(self, "_sync_failures", 0) + 1
            self._sync_consec_timeouts = getattr(self, "_sync_consec_timeouts", 0) + 1
            log(f"State sync timed out for {self.miner_id[-8:]}", "warning", "net0")
            if self._sync_consec_timeouts >= SYNC_MAX_CONSECUTIVE_TIMEOUTS:
                # R49-SYNC-RECOVERY: the channel has now ignored
                # SYNC_MAX_CONSECUTIVE_TIMEOUTS x MOVE_TIMEOUT of
                # get_maze_state (re-sent every SYNC_RESEND_INTERVAL).
                # Stop re-requesting on it: skip the backoff sleep
                # and force a fresh reconnect + re-register instead.
                # The counter resets here so the fresh session
                # starts clean.
                _n = self._sync_consec_timeouts
                self._sync_consec_timeouts = 0
                await self._force_sync_recovery(_n)
                return
            await asyncio.sleep(min(1.0 * (2 ** min(self._sync_failures, 3)), 8.0) + random.uniform(0, 0.5))
        except Exception as e:
            log(f"State sync error for {self.miner_id[-8:]}: {e}", "warning", "net0")
        finally:
            self._sync_waiting = False

    async def _force_sync_recovery(self, timeouts):
        """R49-SYNC-RECOVERY: abandon a dead sync channel and reconnect.

        Called from _request_state_sync_wait after
        SYNC_MAX_CONSECUTIVE_TIMEOUTS consecutive sync timeouts: the
        channel has not answered get_maze_state for ~60 s despite
        re-sends, so re-requesting on it is pointless. Drops the
        socket (ws=None makes the nav loop exit at its top check)
        and schedules the existing R35 M2 _recovery_reconnect() on
        its own task (connect + re-register gets a fresh maze_init);
        its _stop_navigate() cancels the nav task if it is still
        running. Never raises: a failed trigger must not wedge the
        nav loop -- the 3-move-timeout path remains as a backstop.
        No-op when a recovery is already running.
        """
        try:
            _rt = getattr(self, "_recovery_task", None)
            if _rt is not None and not _rt.done():
                log("[R49-SYNC-RECOVERY] recovery already running -- skipping duplicate", "warning", "net0")
                return
            log(f"[R49-SYNC-RECOVERY] {timeouts} consecutive state-sync timeouts -- abandoning channel, reconnecting", "warning", "net0")
            _ws = self.ws
            self.ws = None
            self.registered = False
            self.round_active = False
            self.needs_reinit = True
            if _ws is not None:
                try:
                    await asyncio.wait_for(_ws.close(), timeout=2)
                except Exception:
                    pass
            self._recovery_task = asyncio.create_task(self._recovery_reconnect())
        except Exception as e:
            log(f"[R49-SYNC-RECOVERY] recovery trigger failed: {e}", "error", "net0")

    async def solve_pow_async(self, seed, difficulty):
        loop = asyncio.get_event_loop()
        # CPU-TARGET-1: parallel nonce search across the PoW executor; the
        # worker count follows governor intensity (more target CPU = more
        # threads = faster wall solves = shorter stalls).
        # CPU-TARGET-2: the same intensity throttles sustained draw (duty),
        # so a 1% target converges instead of burning a full core per worker.
        try:
            _inten = min(max(float(getattr(self, "_cpu_intensity", 0.0)), 0.0), 1.0)
        except Exception:
            _inten = 0.0
        try:
            _w = _pow_worker_count(_inten, getattr(self, "_cpu_max_pow", 1))
        except Exception:
            _w = 1
        try:
            _pool = getattr(self, "_pool", None)
            if (_pool is not None and _pool.usable() and _inten >= 0.2
                    and safe_int(difficulty, 0) >= POW_POOL_MIN_DIFFICULTY):
                try:
                    _pw = _pow_worker_count(_inten, _pool.workers)
                    _r = await asyncio.wait_for(_pool.pow(seed, difficulty, _pw, 28.0), timeout=30)
                    if _r != -1:
                        return _r
                except asyncio.TimeoutError:
                    raise
                except Exception as _e:
                    log(f"PoW worker pool failed ({type(_e).__name__}) — falling back to threads", "warning", "net0")
            if _w <= 1 and _inten >= 1.0:
                # Full throttle, one worker: exact legacy path.
                return await asyncio.wait_for(loop.run_in_executor(None, solve_pow, seed, difficulty), timeout=30)
            return await asyncio.wait_for(
                loop.run_in_executor(None, solve_pow_parallel, seed, difficulty,
                                     max(_w, 1), getattr(self, "_pow_executor", None), _inten),
                timeout=30)
        except asyncio.TimeoutError:
            log(f"PoW timed out (diff={difficulty})", "warning", "net0")
            return -1

    def _cpu_step(self, pct) -> float:
        """One governor adjustment (proportional, CPU-TARGET-3): moves the
        intensity by 0.6 x relative error, clamped to [-0.30, +0.20] per tick,
        +-5% deadband; result clamped [0,1]. Returns the intensity.
        Pure apart from attribute reads/writes; unit-testable."""
        try:
            target = float(getattr(self, "cpu_percent", 50))
            inten = float(getattr(self, "_cpu_intensity", 0.5))
        except (TypeError, ValueError):
            return float(getattr(self, "_cpu_intensity", 0.5))
        if pct is None:
            return inten
        try:
            pct = float(pct)
        except (TypeError, ValueError):
            return inten
        # CPU-TARGET-3: proportional control (relative error, +-5% deadband).
        # Fixed +0.10/-0.15 steps took ~20s+ to move and could not follow a
        # continuous knob (training batch/duty).
        err = (target - pct) / max(target, 5.0)
        if abs(err) > 0.05:
            inten = min(1.0, max(0.0, inten + max(-0.30, min(0.20, 0.6 * err))))
        self._cpu_intensity = inten
        return inten

    def _cpu_below_message(self, pct, target):
        """R35 M4 + R36 tunnel merge: CPU-below-target hint, chosen from observed state.

        The governor has no input about registration, maze state, or
        throttling, so blaming the node's rate limits on any idle
        moment was misleading (it fired at the first idle moment,
        e.g. registered with no maze yet, never throttled). The only
        real evidence of throttling is an observed 429, which doubles
        _pace_backoff via _note_rate_limited(). R36 adds the tunnel
        stamp: _note_rate_limited() also records _rate_limited_seen_at,
        so a 429 stays visible for 5 minutes even after _pace_backoff
        has decayed back to 1.0. Rate limits are blamed only when one
        was actually observed (backoff > 1.0 with recent move activity);
        otherwise the message says what is known -- what the miner is
        waiting on. Pure apart from attribute reads; unit-testable."""
        try:
            _backoff = float(getattr(self, "_pace_backoff", 1.0))
        except (TypeError, ValueError):
            _backoff = 1.0
        _last_move = float(getattr(self, "_last_move_time", 0.0) or 0.0)
        _recent_move = _last_move > 0.0 and (time.time() - _last_move) < 60.0
        # R36 (tunnel TUNNEL-PARITY-2): wall-clock recency of the last
        # observed 429, independent of the decaying _pace_backoff.
        _rl_recent = (time.time() - float(getattr(self, "_rate_limited_seen_at", 0.0) or 0.0)) < 300.0
        _hint = ("" if isinstance(self.dqn, D3QNAgent)
                 else "Install numpy (pip install numpy) for multi-core D3QN training. ")
        _head = f"CPU is below target at max intensity ({pct:.0f}% < {target:.0f}%): "
        _tail = f"{_hint}Raising the target further will not add useful work."
        if _backoff > 1.0:
            _rl_note = f"a rate limit was seen earlier (pace backoff x{_backoff:.1f})"
            if _rl_recent:
                _rl_note += ", most recently within the last 5 minutes"
        elif _rl_recent:
            _rl_note = "a rate-limit response was seen within the last 5 minutes (pace backoff has since decayed to 1.0)"
        else:
            _rl_note = "no 429 seen"
        if _backoff > 1.0 and _recent_move:
            return (_head + "the miner is being limited by the node's rate limits "
                    f"(pace backoff x{_backoff:.1f} after rate-limit replies, "
                    f"last move activity {time.time() - _last_move:.0f}s ago), "
                    f"so there is only so much useful work to do. {_tail}")
        if not getattr(self, "registered", False):
            return (_head + "no useful work available -- waiting for registration / "
                    f"maze_init from the node, not a rate limit ({_rl_note}). " + _tail)
        if getattr(self, "maze", None) is None:
            return (_head + "no useful work available -- waiting for maze state from "
                    f"the node (registered, no maze yet), not a rate limit ({_rl_note}). " + _tail)
        if getattr(self, "pow_pending", False):
            return (_head + "no useful work available -- waiting on a wall-hit solve "
                    f"(pow_pending), not a rate limit ({_rl_note}). " + _tail)
        _nt = getattr(self, "nav_task", None)
        if _nt is None or _nt.done():
            return (_head + "no useful work available -- nav task not running "
                    f"(round_active={bool(getattr(self, 'round_active', False))}) while "
                    f"registered with a maze, not a rate limit ({_rl_note}). " + _tail)
        if _rl_recent:
            return (_head + "no useful work available right now; a rate-limit "
                    "response was seen within the last 5 minutes, but with no "
                    "recent move activity it is not the clear cause of the "
                    "current idle moment. " + _tail)
        return (_head + "no useful work available right now and no rate-limit "
                "replies have been seen, so this is not evidence of throttling. " + _tail)

    def _cpu_idle_key(self):
        """R51-MINERSTOP-3: short key for the current idle reason,
        mirroring _cpu_below_message's branch order so the governor
        can re-log when the reason CHANGES (and repeat it while it
        persists) instead of the old one-shot _cpu_below_hinted.
        Pure apart from attribute reads; unit-testable."""
        try:
            _backoff = float(getattr(self, "_pace_backoff", 1.0))
        except (TypeError, ValueError):
            _backoff = 1.0
        _last_move = float(getattr(self, "_last_move_time", 0.0) or 0.0)
        _recent_move = _last_move > 0.0 and (time.time() - _last_move) < 60.0
        _rl_recent = (time.time() - float(getattr(self, "_rate_limited_seen_at", 0.0) or 0.0)) < 300.0
        if _backoff > 1.0 and _recent_move:
            return "rate-limited"
        if not getattr(self, "registered", False):
            return "unregistered"
        if getattr(self, "maze", None) is None:
            return "no-maze"
        if getattr(self, "pow_pending", False):
            return "pow-pending"
        _nt = getattr(self, "nav_task", None)
        if _nt is None or _nt.done():
            return "nav-dead-round_active-" + ("on" if getattr(self, "round_active", False) else "off")
        if _rl_recent:
            return "idle-rate-limit-seen"
        return "idle-unknown"

    async def _cpu_governor_loop(self):
        """CPU-TARGET-1: every 2s, measure process CPU% and nudge intensity
        toward the user target (deadband +-10%): below -> +0.10, above ->
        -0.15. Intensity drives PoW parallelism and training rate live.
        Logs actual-vs-target at most once a minute."""
        while self.running:
            try:
                await asyncio.sleep(2.0)
                if not self.running:
                    break
                _pool = getattr(self, "_pool", None)
                cur = _cpu_sample(_pool.cpu_seconds() if _pool is not None else 0.0)
                pct = _cpu_pct(getattr(self, "_cpu_last", None), cur,
                               getattr(self, "_cpu_cores", 1))
                self._cpu_last = cur
                if pct is None:
                    continue
                self._cpu_actual = pct
                _prev = getattr(self, "_cpu_ema", None)
                self._cpu_ema = pct if _prev is None else 0.5 * pct + 0.5 * _prev   # CPU-TARGET-3: smooth bursty samples
                inten = self._cpu_step(self._cpu_ema)
                now = time.time()
                if now - getattr(self, "_cpu_last_log", 0.0) > 30.0:
                    self._cpu_last_log = now
                    try:
                        _w = _pow_worker_count(inten, getattr(self, "_cpu_max_pow", 1))
                        _t = float(getattr(self, "cpu_percent", 50))
                    except Exception:
                        _w, _t = 1, 50.0
                    _pu = bool(_pool is not None and _pool.usable())
                    _ag, _agn = self.agreement()
                    _ags = f", policy≈planner {_ag*100:.0f}% (n={_agn})" if _ag is not None else ""
                    log(f"CPU {pct:.0f}% / target {_t:.0f}% (intensity {inten:.2f}, "
                        f"PoW x{_w}{' procs' if _pu else ' threads'}, train batch {self._train_batch(inten)}, "
                        f"demos {self._synth_total}{_ags})",
                        "info", "sys0")
                    if inten >= 0.99 and pct < _t * 0.85:
                        # R51-MINERSTOP-3: the old one-shot hint
                        # (_cpu_below_hinted) fired once per process
                        # and then stayed silent through an hour-long
                        # stall, leaving only the CPU line (Xaver's
                        # live symptom). Re-log when the diagnosed
                        # reason changes, and repeat every 120 s
                        # while the same reason persists; a non-idle
                        # tick clears the stored reason so the next
                        # idle episode logs at once.
                        # Idle gate (added after the live run showed
                        # the repeat firing every 120 s DURING normal
                        # mining: CPU often sits below target while
                        # the miner is winning blocks, and the hint
                        # text claims 'no useful work available').
                        # Only log when there has been no move
                        # activity for >= 60 s, or when the reason is
                        # rate-limiting (informative even with recent
                        # moves). _last_move_time is refreshed on
                        # navigate() start and on every move ack.
                        _key = self._cpu_idle_key()
                        _lm = float(getattr(self, "_last_move_time", 0.0) or 0.0)
                        _idle_for = (time.time() - _lm) if _lm > 0.0 else 1e9
                        if _idle_for < 60.0 and _key != "rate-limited":
                            self._cpu_below_key = None
                        else:
                            _now = time.time()
                            _last_key = getattr(self, "_cpu_below_key", None)
                            _last_t = float(getattr(self, "_cpu_below_at", 0.0) or 0.0)
                            if _key != _last_key or (_now - _last_t) >= 120.0:
                                self._cpu_below_key = _key
                                self._cpu_below_at = _now
                                # R35 M4: the old text blamed the node's rate
                                # limits on any idle moment; the governor has
                                # no throttling input. Pick the text from
                                # observed state (see _cpu_below_message).
                                log(self._cpu_below_message(pct, _t), "info", "sys0")
                    else:
                        self._cpu_below_key = None
            except (asyncio.CancelledError, GeneratorExit):
                break
            except Exception:
                continue

    def _pace_distances(self):
        """(goal_dist, ghost_dist): Manhattan distances from current, or
        None when the endpoint is unknown. Pure; unit-testable."""
        try:
            cur = tuple(self.current) if self.current else None
        except (TypeError, ValueError):
            cur = None
        if cur is None or len(cur) != 3:
            return None, None
        goal_d = None
        try:
            if self.goal and len(self.goal) == 3:
                goal_d = (abs(cur[0] - self.goal[0]) + abs(cur[1] - self.goal[1])
                          + abs(cur[2] - self.goal[2]))
        except (TypeError, ValueError):
            goal_d = None
        ghost_d = None
        try:
            if self.ghost and len(self.ghost) == 3:
                ghost_d = (abs(cur[0] - self.ghost[0]) + abs(cur[1] - self.ghost[1])
                           + abs(cur[2] - self.ghost[2]))
        except (TypeError, ValueError):
            ghost_d = None
        return goal_d, ghost_d

    def _adaptive_pace(self) -> float:
        """Inter-move delay in seconds for the next maze_move.

        Three layers, cheapest first: (1) rolling client-side budget guard
        mirroring the server's 1200/60s window with margin — over budget
        returns a long recheck delay; (2) the pricier of urgency vs cost:
        urgency from goal/ghost closeness (far goal + no ghost = brisk;
        final steps or ghost on our tail = deliberate), cost from the
        recent wall-hit fraction (each wall hit costs an extra solve
        request, so wall-dense zones pace slower to hold combined
        requests/sec under PACE_TARGET_RPS); both scaled by (3) the AIMD
        backoff multiplier from observed rejections. Pure apart from
        time.time(); unit-testable."""
        now = time.time()
        q = self._pace_window
        while q and now - q[0] > PACE_WINDOW_S:
            q.popleft()
        if len(q) >= PACE_BUDGET:
            return 1.0
        goal_d, ghost_d = self._pace_distances()
        # PACE-2: goal/ghost distance is logged but does not scale the
        # interval. The ghost advances per MOVE, not per second, so slowing
        # down near it buys no safety. Cost (wall hits), AIMD backoff and the
        # budget guard still apply; see the interval calculation below.
        try:
            backoff = float(self._pace_backoff)
        except (TypeError, ValueError):
            backoff = 1.0
        if not 1.0 <= backoff <= PACE_BACKOFF_MAX:
            backoff = min(max(backoff, 1.0), PACE_BACKOFF_MAX)
        # Real per-iteration cost: 1 request per move + ~1 extra per wall
        # hit (the solve). Hold cost/delay under PACE_TARGET_RPS no matter
        # how urgent the game state is.
        try:
            _walls = list(self._pace_walls)
            wall_frac = (sum(_walls) / len(_walls)) if _walls else 0.0
        except (TypeError, ValueError, AttributeError):
            wall_frac = 0.0
        cost_factor = 1.0 + max(0.0, min(wall_frac, 1.0))
        # PACE-2: the ghost advances per MOVE, never per second, so slowing down near the ghost/goal
        # bought no safety and only cost wall-clock growth. Space SENDS (not sleeps): the network
        # round trip already counts towards the interval, so at ~90-130 ms RTT there is no extra
        # sleep at all. The cap stays PACE_TARGET_RPS (budget guard + AIMD backoff still apply).
        interval = min(max(cost_factor * backoff / PACE_TARGET_RPS, PACE_MIN_DELAY), PACE_MAX_DELAY)
        since = (now - q[-1]) if q else 1e9
        delay = max(0.0, interval - since)
        if delay >= 0.3 and now - self._pace_last_log > 60.0:
            self._pace_last_log = now
            log(f"Pacing moves at {delay:.2f}s (goal_d={goal_d} ghost_d={ghost_d} backoff={backoff:.1f} wall_frac={wall_frac:.2f})",
                "info", "pog0")
        return delay

    def _note_wall_hit(self):
        """A wall hit costs an extra solve request — record it so the cost
        model slows wall-dense zones. Capped deque, never raises."""
        try:
            self._pace_walls.append(1)
        except (AttributeError, TypeError):
            pass

    def _note_clean_move(self):
        """A move with no wall hit — record it for the cost model."""
        try:
            self._pace_walls.append(0)
        except (AttributeError, TypeError):
            pass

    def _note_rate_limited(self):
        """AIMD decrease: a server 429 doubles the pacing backoff (capped).
        Throttled warning so a sustained limit doesn't spam the log."""
        # TUNNEL-PARITY-2: stamp every observed 429, so the CPU governor
        # can say whether a rate limit was actually seen (and when).
        self._rate_limited_seen_at = time.time()
        try:
            self._pace_backoff = min(PACE_BACKOFF_MAX, float(self._pace_backoff) * 2.0)
        except (TypeError, ValueError):
            self._pace_backoff = 2.0
        now = time.time()
        if now - self._pace_last_rl_log > 30.0:
            self._pace_last_rl_log = now
            log(f"{_c(YLW, 'Node rate limit hit')} — backing off to ~{PACE_BASE_DELAY * self._pace_backoff:.2f}s/move",
                "warning", "net0")

    def _note_move_rejected(self):
        """Any non-429 rejection (wall/out-of-bounds/nonce/signature):
        the move still consumed budget, and rejects arrive in bursts while
        the local view is stale — bump the backoff mildly so reject loops
        self-throttle instead of spinning at pace speed into a resync
        storm. Sized (+0.1) against the 0.97 accept-decay so mixed
        exploration (~30% rejects) equilibrates near ~1.4, while genuine
        thrash (50%+) still climbs hard. Accepted moves decay it back."""
        try:
            self._pace_backoff = min(PACE_BACKOFF_MAX, float(self._pace_backoff) + 0.1)
        except (TypeError, ValueError):
            self._pace_backoff = 1.1

    def _note_move_accepted(self):
        """AIMD increase: each accepted move recovers a little backoff."""
        try:
            self._pace_backoff = max(1.0, float(self._pace_backoff) * 0.97)
        except (TypeError, ValueError):
            self._pace_backoff = 1.0

    def _train_batch(self, inten) -> int:
        """Batch size follows governor intensity: D3QN 64..4096 (numpy matmuls
        release the GIL and BLAS spreads them across cores); legacy pure-Python
        DQN 32..96 (it is single-threaded, so cost grows linearly)."""
        try:
            f = min(max(float(inten), 0.0), 1.0)
        except (TypeError, ValueError):
            f = 0.0
        if isinstance(self.dqn, D3QNAgent):
            return int(64 + f * (1024 - 64))  # MINER-CACHE-1: 4096 starved giant-maze gen
        return int(32 + f * 64)

    def _note_agreement(self, state, action):
        """TRAIN-2: does the learned policy pick the planner's move? Non-blocking: skips the
        sample if the trainer holds the net's lock, so it can never stall a move."""
        d = self.dqn
        if not isinstance(d, D3QNAgent) or len(d.memory) < d.min_memory:
            return
        try:
            if not d.lock.acquire(False):
                return
            try:
                q, _ = d._forward(d.np.asarray(state, d.np.float32).reshape(1, -1), d.p)
            finally:
                d.lock.release()
            valid = get_valid_actions(self.maze, self.current, self.size)
            if valid:
                pick = max(valid, key=lambda a: float(q[0][a]))
                self._agree.append(1 if pick == action else 0)
        except Exception:
            pass

    def agreement(self):
        n = len(self._agree)
        return (sum(self._agree) / n if n else None), n

    def _synth_demos(self, n):
        """TRAIN-2 (Dyna-style): the miner holds the full maze, so it can label unlimited states with
        the exact answer (follow the BFS distance-to-goal field, step away from the ghost) instead
        of replaying the same few hundred real moves. Pure data generation, no network traffic."""
        d = self.dqn
        maze, goal, size = self.maze, self.goal, self.size
        if not isinstance(d, D3QNAgent) or not maze or not goal or not size or not self._maze_consistent():
            return 0
        goal = tuple(goal)
        key = (id(maze), goal, size, len(self.local_walls))
        c = self._synth_cache
        if c is None or c[0] != key:
            dist = {goal: 0}
            q = deque([goal])
            while q:
                cx, cy, cz = q.popleft()
                for dx, dy, dz in DIR_OFFSETS:
                    nx, ny, nz = cx + dx, cy + dy, cz + dz
                    if (0 <= nx < size and 0 <= ny < size and 0 <= nz < size and (nx, ny, nz) not in dist
                            and maze[nz][ny][nx] == 0 and (nx, ny, nz) not in self.local_walls):
                        dist[(nx, ny, nz)] = dist[(cx, cy, cz)] + 1
                        q.append((nx, ny, nz))
            c = self._synth_cache = (key, dist, [p for p in dist if p != goal])
        dist, cells = c[1], c[2]
        if len(cells) < 2:
            return 0
        made = 0
        rnd = random.random
        for _ in range(int(n)):
            pos = random.choice(cells)
            ghost = None
            if size > 5 and rnd() < 0.7:
                g = random.choice(cells)
                if g != pos:
                    ghost = g
            best, bkey = None, None
            for a, (dx, dy, dz) in enumerate(DIR_OFFSETS):
                nb = (pos[0] + dx, pos[1] + dy, pos[2] + dz)
                dn = dist.get(nb)
                if dn is None or nb == ghost:
                    continue
                gdist = (abs(nb[0] - ghost[0]) + abs(nb[1] - ghost[1]) + abs(nb[2] - ghost[2])) if ghost else 9
                k = (1 if gdist <= 1 else 0, dn, -gdist)      # never step next to the ghost if avoidable, then shortest, then farthest
                if bkey is None or k < bkey:
                    best, bkey = (a, nb), k
            if best is None:
                continue
            a, nb = best
            s0 = extract_dqn_state(maze, pos, goal, ghost, size)
            s1 = extract_dqn_state(maze, nb, goal, ghost, size)
            done = nb == goal
            r = 10.0 if done else -0.01
            if not done:
                od = abs(s0[27]) * 10 + abs(s0[28]) * 10 + abs(s0[29]) * 10
                nd = abs(s1[27]) * 10 + abs(s1[28]) * 10 + abs(s1[29]) * 10
                r += 0.5 if nd < od else (-0.2 if nd > od else 0.0)
                if ghost and (abs(ghost[0] - nb[0]) + abs(ghost[1] - nb[1]) + abs(ghost[2] - nb[2])) <= 2:
                    r -= 2.0
            d.remember(s0, a, r, s1, done, expert=True)
            made += 1
        self._synth_total += made
        return made

    def _train_loop(self):
        """CPU-TARGET-3: trains in bursts, then idles to hold a duty cycle equal
        to the governor intensity (busy fraction of wall time). The governor
        closes the loop on measured whole-process CPU, so the slider moves the
        real usage. Saves at most every 30 s."""
        _last_save = time.time()
        while self.running:
            _did = False
            _busy = 0.0
            try:
                try:
                    _inten = min(max(float(getattr(self, "_cpu_intensity", 0.0)), 0.0), 1.0)
                except (TypeError, ValueError):
                    _inten = 0.0
                _bs = self._train_batch(_inten)
                _t0 = time.perf_counter()
                if isinstance(self.dqn, D3QNAgent):
                    try:
                        self._synth_demos(int(64 + _inten * 192))
                    except Exception as _e:
                        log(f"Synthetic demos failed: {type(_e).__name__}: {_e}", "warning", "dqn0")
                    for _ in range(1 + int(_inten * 3)):
                        if not self.running:
                            break
                        if self.dqn.replay(_bs):
                            _did = True
                else:
                    self.dqn.batch_size = _bs
                    if len(self.dqn.memory) >= self.dqn.batch_size:
                        for _ in range(1 + int(_inten * 3)):
                            self.dqn.replay()
                            _did = True
                            if not self.running:
                                break
                _busy = time.perf_counter() - _t0
                if time.time() - _last_save > 30.0:
                    _last_save = time.time()
                    self.dqn.save(self._dqn_model_path())
            except (websockets.exceptions.ConnectionClosed, OSError, json.JSONDecodeError) as e:
                log(f"Training error: {e}", "warning", "dqn0")
            except Exception as e:
                log(f"Training step failed: {type(e).__name__}: {e}", "warning", "dqn0")
                time.sleep(1.0)
            _duty = max(0.02, min(1.0, _inten))
            _sleep = (_busy * (1.0 - _duty) / _duty) if _did else 0.5
            time.sleep(min(max(_sleep, 0.005), 4.0))

    async def _deep_plan_upgrade(self, dir_idx, method, known, forbidden):
        """CPU-TARGET-3: when the fast inline A*/BFS (10k/5k node budgets) could
        only produce a partial or heuristic move, ask the worker pool for a deep
        plan (A* up to 400k nodes, then a big BFS) off the event loop. Waits
        <= 0.35 s; the answer is used only if it is a legal, non-wall move."""
        try:
            pool = getattr(self, "_pool", None)
            inten = min(max(float(getattr(self, "_cpu_intensity", 0.0)), 0.0), 1.0)
            if (pool is None or not pool.usable() or inten < 0.25
                    or method not in ("bfs", "heuristic", "random", "random_fallback")
                    or self.current is None or self.goal is None or self.current == self.goal):
                return dir_idx, method
            budget = int(10_000 + inten * (DEEP_PLAN_MAX_NODES - 10_000))
            res = await asyncio.wait_for(
                pool.deep_plan(self.maze, self.current, self.goal, self.ghost,
                               known or (), forbidden or (), budget), timeout=0.35)
        except Exception:
            return dir_idx, method
        if not res:
            return dir_idx, method
        idx, _plen, kind = res
        if not (kind == "astar" or method in ("heuristic", "random", "random_fallback")):
            return dir_idx, method
        valid = get_valid_actions(self.maze, self.current, self.size)
        if idx not in valid:
            return dir_idx, method
        dx, dy, dz = DIR_OFFSETS[idx]
        nxt = (self.current[0] + dx, self.current[1] + dy, self.current[2] + dz)
        if (known and nxt in known) or (forbidden and nxt in forbidden and len(valid) > 1):
            return dir_idx, method
        return idx, "deep_" + kind

    def start_training(self):
        self._train_task = asyncio.get_event_loop().run_in_executor(self._train_executor, self._train_loop)

    async def _send_drawing(self, drawing, size=None):
        # R63: signal to the node that this miner is drawing
        # (generating) its maze and its current maze is frozen. The node
        # logs it. Lottery eligibility is NOT changed here
        # (that would be a consensus-adjacent change — pending Xaver's
        # decision; see the maze-scaling freeze rule).
        try:
            if not getattr(self, "ws", None):
                return
            await self.ws.send(json.dumps({
                "type": "miner_drawing",
                "miner_id": self.miner_id,
                "maze_id": self.maze_id,
                "size": int(size) if size is not None else int(self.size or 0),
                "drawing": bool(drawing),
            }))
        except Exception:
            pass

    async def navigate(self):
        if self.maze is None or self.current is None or self.goal is None:
            return
        if self._train_task is None:
            self.start_training()
        if self.current == self.goal:
            log(f"Start == goal ({self.current}), waiting for new state", "warning", "pog0")
            await asyncio.sleep(5)
            return

        self.steps = 0
        self.accepted = 0
        self.attempts = 0
        self.local_walls.clear()
        self.start_time = time.time()
        self._nav_start_time = time.time()
        self._last_move_time = time.time()
        self.pow_pending = False
        self._stuck_counter = 0
        self._consecutive_wall_hits = 0
        self.needs_reinit = False

        if self._last_logged_block != self.block_id:
            self._last_logged_block = self.block_id
            log(f"Mining Block #{self.block_id} | Size: {self.size}³ | Miner: {self.miner_id[-8:]}", "info", "pog0")

        try:
            await self._navigate_loop()
        except Exception as e:
            log(f"{_c(RED, 'Navigate crashed')}: {e}", "error", "pog0")

    async def _reroute_entries(self, fetch=None):
        """Registry entries via a thread (bounded fetch), or raise."""
        fetch = fetch or (lambda: _fetch_registry_payload(
            timeout=REROUTE_FETCH_TIMEOUT_S, attempts=1))
        payload = await asyncio.wait_for(
            asyncio.to_thread(fetch), timeout=REROUTE_FETCH_TIMEOUT_S + 5.0)
        return _parse_registry_nodes(payload)

    async def _reroute_check_once(self, fetch=None, probe=None, now=None):
        """One mid-session load check. Returns a short action string.

        Moves only on REROUTE_OVER_CHECKS consecutive over-cap checks
        naming the same roomy target, outside the cooldown, after the
        target answers a probe and no move ack is in flight. The move
        itself is a clean disconnect; run() reconnects to the new
        node_url and re-registers with the same maze key, so maze
        growth/identity carry over via chain state + resync."""
        now = time.time() if now is None else now
        if getattr(self, "node_mode", "auto") == "pinned":
            return "pinned"
        if not self.registered or not _ws_is_open(self.ws):
            return "not-registered"
        if now - getattr(self, "_reroute_last_move", 0.0) < REROUTE_COOLDOWN_S:
            return "cooldown"
        try:
            entries = await self._reroute_entries(fetch)
        except Exception as e:
            return "registry-error:%s" % type(e).__name__
        target, reason = _reroute_target(entries, self.node_url)
        if target is None:
            self._reroute_over_streak = 0
            self._reroute_streak_target = None
            return "stay:" + reason
        if self._reroute_streak_target == target["url"]:
            self._reroute_over_streak += 1
        else:
            self._reroute_streak_target = target["url"]
            self._reroute_over_streak = 1
        if self._reroute_over_streak < REROUTE_OVER_CHECKS:
            return "over-%d:%s" % (self._reroute_over_streak, reason)
        probe = probe or _probe_node_url
        try:
            ping = await asyncio.wait_for(
                asyncio.to_thread(probe, target["url"]),
                timeout=REGISTRY_PROBE_TIMEOUT + 2.0)
        except Exception:
            ping = None
        if ping is None or ping is False:
            self._reroute_over_streak = 0
            self._reroute_streak_target = None
            return "target-dead"
        # Let an in-flight move ack land first (bounded; mining and
        # the ack wait run on other tasks meanwhile).
        for _ in range(60):
            _pa = getattr(self, "pending_ack", None)
            if _pa is None or _pa.done():
                break
            await asyncio.sleep(0.5)
        else:
            return "defer-pending-ack"
        if not self.registered or not _ws_is_open(self.ws):
            return "not-registered"
        _old = self.node_url
        log(f"[REROUTE] {reason}; moving to {target['url']} "
            f"({target.get('miners')} miners, height {target.get('height')}) "
            f"from {_old} — same maze key, re-register + resync", "warning", "net0")
        self._reroute_over_streak = 0
        self._reroute_streak_target = None
        self._reroute_last_move = now
        self._rerouted_at = now
        self._reroute_inuse_retries = 0
        self.node_url = target["url"]
        if self.node_mode == "registry":
            try:
                _st = load_settings()
                _save_node_url(_st, target["url"], mode="registry")
            except Exception:
                pass
        self._skip_drop_reroute = True
        self._session_dropped = True
        self.registered = False
        self.round_active = False
        await self.disconnect()
        return "moved:" + target["url"]

    async def _reroute_on_drop(self, fetch=None, probe=None, now=None):
        """Re-query the registry after a disconnect/degrade and pick a
        less-loaded node when the current one is full/gone. Bounded;
        any failure keeps the current node (never stall)."""
        now = time.time() if now is None else now
        if getattr(self, "node_mode", "auto") == "pinned":
            return "pinned"
        try:
            entries = await self._reroute_entries(fetch)
        except Exception as e:
            return "registry-error:%s" % type(e).__name__
        if not entries:
            return "stay:no registry nodes"
        target, reason = _drop_reroute_target(entries, self.node_url)
        if target is None:
            return "stay:" + reason
        probe = probe or _probe_node_url
        try:
            ping = await asyncio.wait_for(
                asyncio.to_thread(probe, target["url"]),
                timeout=REGISTRY_PROBE_TIMEOUT + 2.0)
        except Exception:
            ping = None
        if ping is None or ping is False:
            return "target-dead"
        log(f"[REROUTE] reconnect: {reason}; using {target['url']} "
            f"({target.get('miners')} miners) instead of {self.node_url}",
            "warning", "net0")
        self.node_url = target["url"]
        self._reroute_last_move = now
        self._rerouted_at = now
        self._reroute_inuse_retries = 0
        if self.node_mode == "registry":
            try:
                _st = load_settings()
                _save_node_url(_st, target["url"], mode="registry")
            except Exception:
                pass
        return "moved:" + target["url"]

    async def _reroute_monitor(self):
        if getattr(self, "node_mode", "auto") == "pinned":
            return
        while self.running:
            await asyncio.sleep(REROUTE_CHECK_INTERVAL_S)
            if not self.running:
                break
            try:
                _action = await self._reroute_check_once()
                if not _action.startswith(("stay:", "not-registered", "cooldown")):
                    log(f"[REROUTE] check: {_action}", "info", "net0")
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log(f"[REROUTE] check failed ({type(e).__name__}: {e}); staying", "warning", "net0")

    async def _recovery_reconnect(self):
        """R35 M2: reconnect + re-register after a persistent stall.

        Runs on its own task, never on the nav task: connect() and
        register() both call _stop_navigate(), which cancels the nav
        task -- called inline from the nav loop that cancelled the
        recovery itself (CancelledError is not an Exception, so it
        sailed through every handler and _recovery_done was never
        set). The nav loop schedules this and returns; by the time
        it runs, the nav task is done, so the cancel is a no-op."""
        try:
            await self.connect()
            if await self.register():
                await self.request_state_sync()
                log(f"Recovery: re-registered with node", "success", "net0")
                self._recovery_done = True
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log(f"Recovery reconnect failed: {e}", "error", "net0")
        finally:
            if getattr(self, "_recovery_task", None) is asyncio.current_task():
                self._recovery_task = None

    async def _navigate_loop(self):
        consecutive_timeouts = 0
        last_report_time = time.time()

        while True:
            if not self.ws:
                break

            if self.pow_pending:
                # R35 M1 (wedge guard): pow_pending must never spin
                # forever. If it has been set longer than a move
                # timeout + 5 s with no solve ack, clear it so the
                # loop can attempt a move again.
                _pow_age = time.time() - float(getattr(self, "_pow_pending_since", 0.0) or 0.0)
                if _pow_age > MOVE_TIMEOUT + 5.0:
                    log(f"pow_pending wedge guard -- clearing stale pow_pending (age {_pow_age:.1f}s > MOVE_TIMEOUT+5s)", "warning", "pog0")
                    self.pow_pending = False
                    self._pow_pending_since = 0.0
                else:
                    await asyncio.sleep(0.1)
                    continue

            now = time.time()

            known = self.local_walls
            forbidden_positions = set(self.sealed_cells) if self._seal_mode is None else set()
            # R63: user-set max maze size (a LOCAL miner choice,
            # NOT a chain rule). At/above the cap, treat the goal as forbidden
            # so the planner never picks a catch move and the maze never grows.
            if getattr(self, "max_maze_size", 0) and self.size >= self.max_maze_size and self.goal is not None:
                forbidden_positions.add(tuple(self.goal))
            is_oscillating = False

            if len(self._pos_history) >= 4:
                a, b, c, d = list(self._pos_history)[-4:]
                if a == c and b == d and a != b:
                    is_oscillating = True
                    forbidden_positions.add(a)

            if not is_oscillating and len(self._pos_history) >= 6:
                p1, p2, p3, p4, p5, p6 = list(self._pos_history)[-6:]
                if p1 == p4 and p2 == p5 and p3 == p6 and len({p1, p2, p3}) == 3:
                    is_oscillating = True
                    forbidden_positions.add(p4)

            if is_oscillating:
                self._oscillation_detected += 1
                if self._oscillation_detected >= 2:
                    now_ts = time.time()
                    if now_ts - self._last_oscillation_log > 5.0:
                        log(f"{_c(YLW, 'Oscillation cycle detected')} at {self.current} — forcing random moves", "warning", "pog0")
                        self._last_oscillation_log = now_ts
                    self._random_move_cooldown = 8
                    self._oscillation_detected = 0
                    # MAPFIX-1: random moves cannot fix a wrong map. A second detection within
                    # 45 s means the belief is bad -> drop learned walls/plan and resync.
                    self._osc_events.append(now_ts)
                    if sum(1 for t in self._osc_events if now_ts - t < 45.0) >= 2:
                        self._osc_events.clear()
                        await self._recover_map("repeated oscillation")
                        continue
            else:
                self._oscillation_detected = 0
            if self.current == getattr(self, "_last_probe_pos", None):
                self._same_pos_count = getattr(self, "_same_pos_count", 0) + 1
            else:
                self._same_pos_count = 0
            self._last_probe_pos = self.current
            if self._same_pos_count >= 20:
                log(f"Position unchanged for {self._same_pos_count} iterations at {self.current} — full state resync", "warning", "pog0")
                self._same_pos_count = 0
                self._random_move_cooldown = 0
                self._oscillation_detected = 0
                self.local_walls.clear()
                self._pos_history.clear()
                await self._request_state_sync_wait()
                continue

            
            # MAPFIX-1: map sanity + goal-reachability guard
            if not self._maze_consistent():
                await self._recover_map("map/size mismatch")
                continue
            _sealed_in = False
            if self._unreach_ticks > 0 or self.steps % 4 == 0:
                if self._goal_unreachable():
                    self._unreach_ticks += 1
                    if self._unreach_ticks >= 3:
                        if self._unreach_ticks % 10 == 3:
                            await self._recover_map("goal unreachable in local map")
                            continue
                        _sealed_in = True
                else:
                    self._unreach_ticks = 0
            if _sealed_in:
                # Goal unreachable even on a fresh map: crawl (~1 move/s) instead of burning
                # ~20 requests/s of fees; server-side mutations can still open a way out.
                await asyncio.sleep(0.8)
                dir_idx = random_valid_move(self.maze, self.current, set(), forbidden_positions)
                if dir_idx == -1:
                    dir_idx = random_valid_move(self.maze, self.current, set())
                if dir_idx == -1:
                    await asyncio.sleep(1.0)
                    continue
                method = "sealed_in"
            elif self._random_move_cooldown > 0:
                self._random_move_cooldown -= 1
                dir_idx = random_valid_move(self.maze, self.current, set(), forbidden_positions)
                if dir_idx == -1:
                    dir_idx = random_valid_move(self.maze, self.current, set())
                if dir_idx == -1:
                    await asyncio.sleep(0.1)
                    continue
                method = "anti_oscillation_random"
            else:
                dir_idx, method = self._smart_move(known, forbidden_positions)
                if dir_idx == -1:
                    dir_idx, method = self._lookahead_move(known, forbidden_positions)
                if dir_idx == -1:
                    dir_idx, method = hybrid_move(
                        self.maze, self.current, self.goal, self.ghost,
                        self.size, self.dqn, known_walls=known,
                        visited_recent=set(self._visited_recent),
                        forbidden_positions=forbidden_positions
                    )
                    dir_idx, method = await self._deep_plan_upgrade(dir_idx, method, known, forbidden_positions)

            if dir_idx == -1:
                self._stuck_counter += 1
                free_move = random_valid_move(self.maze, self.current, set(), forbidden_positions)
                if free_move != -1:
                    if self._stuck_counter >= STUCK_THRESHOLD:
                        log(f"Stuck for {self._stuck_counter} moves at {self.current} — resyncing", "warning", "pog0")
                        self._stuck_counter = 0
                        await self._request_state_sync_wait()
                        known = self.local_walls
                        dir_idx = random_valid_move(self.maze, self.current, known, forbidden_positions)
                        if dir_idx == -1:
                            dir_idx = free_move
                            self.local_walls.clear()
                        method = "stuck_resync"
                    else:
                        dir_idx = free_move
                        method = "trapped_random"
                else:
                    log(f"Fully trapped at {self.current} — resyncing", "warning", "pog0")
                    await self._request_state_sync_wait()
                    known = self.local_walls
                    dir_idx = random_valid_move(self.maze, self.current, known, forbidden_positions)
                    if dir_idx == -1:
                        dir_idx = random_valid_move(self.maze, self.current, set())
                    if dir_idx == -1:
                        await asyncio.sleep(0.5)
                        continue
                    method = "trapped_resync"
            else:
                self._stuck_counter = 0

            direction = DIR_NAMES[dir_idx]
            step = self.steps + 1
            dx, dy, dz = DIR_OFFSETS[dir_idx]
            next_pos = (self.current[0] + dx, self.current[1] + dy, self.current[2] + dz)
            # R30: remember whether this move lands on the goal (a catch).
            # Computed now, before the send, so a concurrent goal update
            # cannot change it; the ack wait below uses the longer
            # CATCH_MOVE_TIMEOUT for a catch only.
            _is_catch_move = self.goal is not None and tuple(next_pos) == tuple(self.goal)
            # R31: a ghost-catch move (stepping onto the ghost)
            # also triggers a cold maze regeneration on the node
            # (the restart), so it needs the same longer timeout
            # as a goal catch. self.ghost is refreshed on every
            # ack and is None at size <= 5.
            _is_ghost_catch_move = self.ghost is not None and tuple(next_pos) == tuple(self.ghost)
            # R63: hard guard — never send a goal-catch move at
            # or above the user-set max maze size (backstop for the planner).
            if _is_catch_move and getattr(self, "max_maze_size", 0) and self.size >= self.max_maze_size:
                log(f"[LOCAL-GEN] at max maze size {self.size} (cap {self.max_maze_size}) — skipping goal catch, staying on current maze", "info", "pog0")
                await asyncio.sleep(1.0)
                continue

            if not (0 <= next_pos[0] < self.size and 0 <= next_pos[1] < self.size and 0 <= next_pos[2] < self.size):
                await self.request_state_sync()
                await asyncio.sleep(0.1)
                continue

            self._probe_cell = tuple(next_pos) if (self._seal_mode is None and tuple(next_pos) in self.sealed_cells) else None
            self._visited_recent.append(self.current)
            self.prev_state = extract_dqn_state(self.maze, self.current, self.goal, self.ghost, self.size)
            self.prev_action = dir_idx
            if method in EXPERT_METHODS:
                self._note_agreement(self.prev_state, dir_idx)
            self.attempts += 1
            self.total_attempted_moves += 1
            self.pending_ack = asyncio.get_event_loop().create_future()

            move_nonce = self.movenonce + 1
            if getattr(self, "_mut_epoch", None) is not None:
                auth_msg = canonical_json_bytes({
                    "domain": "MCXPOGMOVEV2", "chainid": CHAIN_ID,
                    "minerid": self.miner_id, "mazeid": self.maze_id,
                    "mazeversion": self.growthcount, "movenonce": move_nonce,
                    "direction": direction,
                    "mut_epoch": self._mut_epoch,
                    "mut_entropy_height": self._mut_entropy_height,
                })
            else:
                auth_msg = canonical_json_bytes({
                    "domain": "MCXPOGMOVEV1", "chainid": CHAIN_ID,
                    "minerid": self.miner_id, "mazeid": self.maze_id,
                    "mazeversion": self.growthcount, "movenonce": move_nonce,
                    "direction": direction,
                })
            loop = asyncio.get_event_loop()
            sig = await loop.run_in_executor(None, sign_bytes, self.privkey, auth_msg)
            self.sent_nonce = move_nonce

            payload = {
                "type": "maze_move", "miner_id": self.miner_id, "maze_id": self.maze_id,
                "direction": direction, "signature": sig, "move_nonce": move_nonce,
            }
            if getattr(self, "_mut_epoch", None) is not None:
                # V2 signature binds these; node verifies V1 when
                # absent, so omitting them = Invalid signature loop.
                payload["mut_epoch"] = self._mut_epoch
                payload["mut_entropy_height"] = self._mut_entropy_height

            ping_start = time.time()
            try:
                if not self.ws:
                    break
                # MINER-PACE-1: adaptive inter-move delay (goal/ghost
                # urgency + AIMD backoff + budget guard) before every send.
                pace = self._adaptive_pace()
                if pace > 0:
                    await asyncio.sleep(pace)
                if not self.ws:
                    break
                await self.ws.send(json.dumps(payload))
                try:
                    self._pace_window.append(time.time())
                except (AttributeError, TypeError):
                    pass
                ack = await asyncio.wait_for(self.pending_ack, timeout=(CATCH_MOVE_TIMEOUT if (_is_catch_move or _is_ghost_catch_move) else MOVE_TIMEOUT))
                self.last_ping = (time.time() - ping_start) * 1000

                if ack.get("type") == "wall_hit":
                    if self._probe_cell is not None and self._seal_mode is None and self._probe_cell == tuple(next_pos):
                        self._set_seal_mode("enforced")
                    self._probe_cell = None
                    seed = ack["seed"]
                    difficulty = ack.get("difficulty", POW_DIFFICULTY)
                    # MINER-PACE-1: a wall hit costs an extra solve request —
                    # feed the cost model so wall-dense zones pace slower.
                    self._note_wall_hit()
                    if ack.get("ghost") and self.size > 5:
                        self.ghost = tuple(ack["ghost"])
                    elif self.size <= 5:
                        self.ghost = None
                    if ack.get("position"):
                        self.current = tuple(ack["position"])
                    if ack.get("size") is not None:
                        self.size = safe_int(ack["size"], self.size)
                    # R28: do NOT adopt movenonce from a wall-hit reply.
                    # A wall hit consumes no nonce, so the reply carries
                    # the ATTEMPTED nonce; adopting it would put the miner
                    # one nonce ahead of the DB, and the solve reply (which
                    # stamps the DB nonce = sent_nonce - 1) would then be
                    # rejected as stale. Keep the DB nonce instead.
                    if ack.get("growthcount") is not None:
                        self.growthcount = safe_int(ack["growthcount"], self.growthcount)
                    self.pow_pending = True
                    self._pow_pending_since = time.time()
                    nonce = await self.solve_pow_async(seed, difficulty)
                    if nonce == -1:
                        self.pow_pending = False
                        continue
                    self.pending_ack = asyncio.get_event_loop().create_future()
                    if not self.ws:
                        break
                    await self.ws.send(json.dumps({
                        "type": "wall_hit_solve", "miner_id": self.miner_id,
                        "maze_id": self.maze_id, "nonce": nonce
                    }))
                    try:
                        self._pace_window.append(time.time())
                    except (AttributeError, TypeError):
                        pass
                    sol_ack = await asyncio.wait_for(self.pending_ack, timeout=MOVE_TIMEOUT)
                    if sol_ack.get("accepted"):
                        self.pow_pending = False
                        caught = sol_ack.get("caught", False)
                        # MAPFIX-1: the node's wall_hit_solved reply carries the AUTHORITATIVE maze
                        # and, if the ghost caught us during the wall-hit move, a NEW position/size/
                        # goal (the earlier wall_hit reply still has the OLD ones). Ignoring both left
                        # the miner planning on a stale map of the wrong size = endless A-B-A-B.
                        _reloc = self._solve_relocated(sol_ack)
                        self._adopt_solve_maze(sol_ack)
                        wall_pos = (self.current[0] + dx, self.current[1] + dy, self.current[2] + dz)
                        wx, wy, wz = wall_pos
                        if not _reloc:
                            if self.maze and 0 <= wz < self.size and 0 <= wy < self.size and 0 <= wx < self.size:
                                self.maze[wz][wy][wx] = 1
                            self.local_walls.add(wall_pos)
                        self._consecutive_wall_hits += 1
                        self.total_walls_solved += 1
                        if sol_ack.get("sealed_walls") and not _reloc:
                            self._note_sealed(sol_ack["sealed_walls"])
                        if sol_ack.get("ghost"):
                            self.ghost = tuple(sol_ack["ghost"])
                        if sol_ack.get("position"):
                            self.current = tuple(sol_ack["position"])
                            self._pos_history.append(self.current)
                        if sol_ack.get("goal"):
                            self.goal = tuple(sol_ack["goal"])
                        if sol_ack.get("size") is not None:
                            self.size = safe_int(sol_ack["size"], self.size)
                        if sol_ack.get("movenonce") is not None:
                            self.movenonce = safe_int(sol_ack["movenonce"], self.movenonce)
                        if sol_ack.get("growthcount") is not None:
                            self.growthcount = safe_int(sol_ack["growthcount"], self.growthcount)
                        if caught or _reloc:
                            log(f"{_c(RED, 'Ghost caught during PoW!')} Maze is now {self.size}\u00b3 — new map adopted", "warning", "pog0")
                            self._reset_state()
                            if self.nav_task and not self.nav_task.done():
                                self.nav_task.cancel()
                            self.nav_task = asyncio.create_task(self.navigate())
                            continue
                        if self._consecutive_wall_hits % 10 == 0 or self._consecutive_wall_hits <= 3:
                            log(f"Wall #{self._consecutive_wall_hits} solved", "info", "pog0")
                        self._stuck_counter = 0
                        if self._consecutive_wall_hits >= 5:
                            log(f"{self._consecutive_wall_hits} walls — resyncing state", "warning", "pog0")
                            await self._request_state_sync_wait()
                            self._consecutive_wall_hits = 0
                    else:
                        self.pow_pending = False
                        # MINER-PACE-1: a rate-limited solve still burns
                        # budget — back off so the next moves slow down.
                        try:
                            _sol_err = str(sol_ack.get("error", "") or "").lower()
                        except (AttributeError, TypeError, ValueError):
                            _sol_err = ""
                        if "rate limit" in _sol_err:
                            self._note_rate_limited()
                    continue

                if ack.get("success"):
                    self.steps = step
                    self.accepted += 1
                    self.total_accepted_moves += 1
                    self._note_accepted_m()
                    consecutive_timeouts = 0
                    self._note_move_accepted()
                    self._note_clean_move()
                    self._consecutive_wall_hits = 0
                    self._stuck_counter = 0
                    # too many steps without hitting the goal, resync
                    max_steps = self.size ** 3 * 2
                    if self.steps > max_steps and self.steps % max_steps == 0:
                        log(f"{self.steps} steps without goal — resyncing", "warning", "pog0")
                        await self._request_state_sync_wait()
                    st = ack.get("state", {}) or {}
                    if st.get("movenonce") is not None:
                        self.movenonce = safe_int(st["movenonce"], self.movenonce)
                    else:
                        self.movenonce = self.sent_nonce
                    if st.get("size") is not None and safe_int(st["size"], self.size) != self.size and not st.get("caught"):
                        # OOB-SHRINK-1: tick ghost shrink relocated us
                        # silently; adopt node truth before next move.
                        log(f"Maze size changed {self.size}->{st['size']} (ghost shrink) — resyncing", "warning", "pog0")
                        if st.get("position"):
                            self.current = tuple(st["position"])
                        try:
                            await self._request_state_sync_wait(force=True)
                        except (websockets.exceptions.ConnectionClosed, OSError):
                            pass
                        continue
                    self.current = next_pos
                    self._pos_history.append(self.current)
                    caught = False

                    if self._probe_cell is not None and self._probe_cell == tuple(next_pos) and self._seal_mode is None:
                        self._set_seal_mode("cosmetic")        # moved INTO a reported seal: node does not enforce it
                    self._probe_cell = None
                    if ack.get("sealed_walls") and self.maze:
                        self._note_sealed(ack["sealed_walls"])
                        if self._seal_mode == "enforced":
                            self._visited_recent.clear()
                    if st.get("opened_walls") and self.maze:
                        self._note_opened(st["opened_walls"])

                    if st.get("caught"):
                        caught = True
                        # R63: the grown maze arrives in the catch ack.
                        # Generate it locally from the seed, verify vs maze_root,
                        # fall back to the node-sent maze on any mismatch/failure.
                        if getattr(self, "local_gen_enabled", True) and ack.get("seed_hex"):
                            await self._send_drawing(True, ack.get("size", self.size))
                            try:
                                _lg_t0 = time.time()
                                _lg = await asyncio.get_event_loop().run_in_executor(
                                    None, _local_gen_dense, ack["seed_hex"],
                                    int(ack.get("size", self.size)),
                                    int(ack.get("density_ppm", 500000)),
                                    int(ack.get("turb_ppm", 0)))
                                _lg_dt = time.time() - _lg_t0
                                if _lg is not None:
                                    _lg_maze, _lg_root = _lg
                                    self._local_gen_stats["generated"] += 1
                                    if ack.get("maze_root") and _lg_root == ack["maze_root"]:
                                        self.maze = _lg_maze
                                        self._local_gen_stats["matched"] += 1
                                        log(f"[LOCAL-GEN] catch size={ack.get("size")} root MATCH {_lg_root[:12]}.. took {_lg_dt:.1f}s — using LOCAL maze", "info", "pog0")
                                    else:
                                        self._local_gen_stats["mismatch"] += 1
                                        log(f"[LOCAL-GEN] catch size={ack.get("size")} root MISMATCH local={_lg_root[:12]}.. node={str(ack.get("maze_root"))[:12]}.. took {_lg_dt:.1f}s — using node-sent maze", "error", "pog0")
                                        if ack.get("maze"):
                                            self.maze = ack["maze"]
                                else:
                                    self._local_gen_stats["failed"] += 1
                                    log("[LOCAL-GEN] catch local generation returned None — using node-sent maze", "warning", "pog0")
                                    if ack.get("maze"):
                                        self.maze = ack["maze"]
                            except Exception as _lge:
                                self._local_gen_stats["failed"] += 1
                                log(f"[LOCAL-GEN] catch local generation failed ({_lge}) — using node-sent maze", "error", "pog0")
                                if ack.get("maze"):
                                    self.maze = ack["maze"]
                            finally:
                                await self._send_drawing(False, ack.get("size", self.size))
                        elif ack.get("maze"):
                            self.maze = ack["maze"]
                        if ack.get("size") is not None:
                            self.size = safe_int(ack["size"], self.size)
                        if ack.get("start"):
                            self.current = tuple(ack["start"])
                        elif st.get("newspawn"):
                            self.current = tuple(st["newspawn"])
                        if ack.get("goal"):
                            self.goal = tuple(ack["goal"])
                        elif st.get("newgoal"):
                            self.goal = tuple(st["newgoal"])
                        if ack.get("growthcount") is not None:
                            self.growthcount = safe_int(ack["growthcount"], self.growthcount)
                        if ack.get("movenonce") is not None:
                            self.movenonce = safe_int(ack["movenonce"], self.movenonce)
                        if st.get("new_growthcount") is not None:
                            self.growthcount = safe_int(st["new_growthcount"], self.growthcount)
                        if st.get("new_movenonce") is not None:
                            self.movenonce = safe_int(st["new_movenonce"], self.movenonce)
                        self._mut_capture_base(ack.get("seed_hex"))
                        _mf = _mut_fields(ack)
                        if _mf:
                            self._mut_applied_key = None
                            self._mut_apply(_mf)
                        else:
                            self._mut_clear()
                        if not self.maze or len(self.maze) != self.size:
                            await self.request_state_sync()
                            return
                        self.total_goals_reached += 1
                        self._reset_state()
                        if self.nav_task and not self.nav_task.done():
                            self.nav_task.cancel()
                        self.nav_task = asyncio.create_task(self.navigate())
                        return
                    else:
                        if st.get("goal"):
                            self.goal = tuple(st["goal"])
                        if st.get("newgoal"):
                            self.goal = tuple(st["newgoal"])
                            if st.get("newspawn"):
                                self.current = tuple(st["newspawn"])
                        if st.get("position"):
                            self.current = tuple(st["position"])

                    computetime = time.time() - (self._last_move_time or time.time())
                    self._last_move_time = time.time()
                    share_type = "goal" if caught else "accept"
                    move_log(self.miner_id, self.accepted, self.attempts, self.current, self.movenonce, computetime, self.last_ping, self.balance, share_type, method or "?", self.m_rate())

                    if self.prev_state is not None:
                        reward = 10.0 if caught else -0.01
                        if not caught:
                            old_d = abs(self.prev_state[27]*10) + abs(self.prev_state[28]*10) + abs(self.prev_state[29]*10)
                            ns = extract_dqn_state(self.maze, self.current, self.goal, self.ghost, self.size)
                            new_d = abs(ns[27]*10) + abs(ns[28]*10) + abs(ns[29]*10)
                            reward += 0.5 if new_d < old_d else (-0.2 if new_d > old_d else 0)
                            if self.ghost:
                                gd = abs(self.ghost[0]-self.current[0]) + abs(self.ghost[1]-self.current[1]) + abs(self.ghost[2]-self.current[2])
                                if gd <= 2:
                                    reward -= 2.0
                        next_state = extract_dqn_state(self.maze, self.current, self.goal, self.ghost, self.size)
                        self.dqn.remember(self.prev_state, self.prev_action, reward, next_state, caught,
                                          expert=(method in EXPERT_METHODS))
                else:
                    msg_lower = str(ack.get("message", "")).lower()
                    rejection_reason = ack.get("message", ack.get("type", "unknown"))
                    if "wall" in msg_lower:
                        wall_pos = (self.current[0] + dx, self.current[1] + dy, self.current[2] + dz)
                        wx, wy, wz = wall_pos
                        if self.maze and 0 <= wz < self.size and 0 <= wy < self.size and 0 <= wx < self.size:
                            self.maze[wz][wy][wx] = 1
                        self.local_walls.add(wall_pos)
                        # MINER-PACE-1: rejected moves count — map disagreement
                        # comes in bursts; throttle the retry loop mildly.
                        self._note_move_rejected()
                        self._consecutive_wall_hits += 1
                        if self._consecutive_wall_hits >= 3:
                            await self._request_state_sync_wait()
                        computetime = time.time() - (self._last_move_time or time.time())
                        move_log(self.miner_id, self.accepted, self.attempts, self.current, self.movenonce, computetime, self.last_ping, self.balance, "wall", method or "?", self.m_rate())
                        if self.prev_state is not None:
                            ns = extract_dqn_state(self.maze, self.current, self.goal, self.ghost, self.size)
                            self.dqn.remember(self.prev_state, self.prev_action, -5.0, ns, False)
                    elif "out of bounds" in msg_lower:
                        log(f"Out of bounds at {next_pos} — resyncing", "warning", "pog0")
                        self._note_move_rejected()
                        _oob = ack.get("state", {}) or {}
                        if _oob.get("position"):
                            self.current = tuple(_oob["position"])
                        if _oob.get("movenonce") is not None:
                            self.movenonce = safe_int(_oob["movenonce"], self.movenonce)
                        if _oob.get("growthcount") is not None:
                            self.growthcount = safe_int(_oob["growthcount"], self.growthcount)
                        self._stuck_counter = 0
                        try:
                            await self._request_state_sync_wait(force=True)
                        except (websockets.exceptions.ConnectionClosed, OSError):
                            pass
                        computetime = time.time() - (self._last_move_time or time.time())
                        move_log(self.miner_id, self.accepted, self.attempts, self.current, self.movenonce, computetime, self.last_ping, self.balance, "reject", method or "?", self.m_rate())
                    elif "nonce" in msg_lower:
                        log(f"Nonce mismatch: {rejection_reason} — resyncing", "warning", "pog0")
                        # NONCE-DESYNC-1: adopt the node's authoritative
                        # expected nonce straight from the rejection. The
                        # node expects `expected` as the NEXT nonce to send,
                        # so our movenonce becomes expected-1. This repairs
                        # the nonce even when the resync below is skipped
                        # (sealed cell) or fails -- a desync can no longer
                        # wedge the miner in an endless mismatch loop.
                        _m = re.search(r"expected\s+(\d+)", str(rejection_reason))
                        if _m:
                            self.movenonce = int(_m.group(1)) - 1
                            log(f"Nonce adopted from rejection: movenonce={self.movenonce}", "info", "pog0")
                        # MINER-PACE-1: stale-nonce retries reject in a tight
                        # loop until the sync lands — throttle them.
                        self._note_move_rejected()
                        try:
                            await self._request_state_sync_wait()
                        except (websockets.exceptions.ConnectionClosed, OSError):
                            pass
                        computetime = time.time() - (self._last_move_time or time.time())
                        move_log(self.miner_id, self.accepted, self.attempts, self.current, self.movenonce, computetime, self.last_ping, self.balance, "reject", method or "?", self.m_rate())
                    else:
                        log(f"Rejected: {rejection_reason}", "warning", "pog0")
                        # BUSY-BACKOFF-1: on "busy, retry", pause before
                        # retrying instead of hammering the node at once.
                        # The node queue (MOVE-QUEUE-1) makes busy rare;
                        # this keeps a stray busy from becoming a storm.
                        if "busy" in msg_lower:
                            await asyncio.sleep(0.5)
                        # MINER-PACE-1: the node's "Rate limit exceeded"
                        # error arrives here — back off multiplicatively and
                        # yield, instead of resync-spinning into more 429s.
                        if "rate limit" in msg_lower:
                            self._note_rate_limited()
                            await asyncio.sleep(1.0)
                            continue
                        # Any other rejection still consumed budget — bump
                        # mildly so unknown-error loops self-throttle.
                        self._note_move_rejected()
                        computetime = time.time() - (self._last_move_time or time.time())
                        move_log(self.miner_id, self.accepted, self.attempts, self.current, self.movenonce, computetime, self.last_ping, self.balance, "reject", method or "?", self.m_rate())
                        # sig or nonce mismatch, resync right away
                        if "signature" in str(rejection_reason).lower() or "nonce" in str(rejection_reason).lower() or "mutation epoch" in str(rejection_reason).lower() or "mut_epoch" in str(rejection_reason).lower():
                            await self._request_state_sync_wait()
                            self._stuck_counter = 0
                            continue
                        # rejected too many times, back off
                        self._stuck_counter += 1
                        if self._stuck_counter >= 5:
                            log(f"{self._stuck_counter} rejections — resyncing state", "warning", "pog0")
                            await self._request_state_sync_wait()
                            self._stuck_counter = 0
                            await asyncio.sleep(0.5)
                        else:
                            await asyncio.sleep(0.2)

            except asyncio.TimeoutError:
                consecutive_timeouts += 1
                # R35 M1: the solve/move ack wait timed out, so the
                # solve is no longer pending. Clear pow_pending here
                # (the generic handler below never runs for
                # TimeoutError, which is caught first) or the loop
                # top spins on pow_pending forever and no move is
                # ever attempted again.
                self.pow_pending = False
                self._pow_pending_since = 0.0
                if self.pending_ack and not self.pending_ack.done():
                    self.pending_ack.cancel()
                    self.pending_ack = None
                log(f"Move timeout #{consecutive_timeouts} for {self.miner_id[-8:]} — resyncing", "warning", "net0")
                try:
                    await self._request_state_sync_wait()
                except (websockets.exceptions.ConnectionClosed, OSError):
                    pass
                if consecutive_timeouts >= 3:
                    log(f"Persistent stall ({consecutive_timeouts} timeouts) — attempting recovery", "warning", "net0")
                    try:
                        if _ws_is_open(self.ws):
                            await self.ws.close()
                    except Exception:
                        pass
                    self.ws = None
                    self.registered = False
                    self.round_active = False
                    self.needs_reinit = True
                    # R35 M2: do NOT await connect()/register() here.
                    # connect() calls _stop_navigate(), which cancels
                    # this nav task itself, so the inline recovery
                    # died with CancelledError before re-registering.
                    # Run the reconnect on its own task and let this
                    # nav loop return cleanly instead.
                    # R49-SYNC-RECOVERY: _request_state_sync_wait
                    # above may already have scheduled a recovery (2
                    # consecutive sync timeouts); never run two
                    # reconnects at once.
                    _rt = getattr(self, "_recovery_task", None)
                    if _rt is None or _rt.done():
                        self._recovery_task = asyncio.create_task(self._recovery_reconnect())
                    return
                # POLISH-6: an elif consecutive_timeouts >= 3
                # was here; it was unreachable — the if >= 3
                # above it returns.
                else:
                    await asyncio.sleep(0.3)
            except Exception as e:
                log(f"Move error: {e}", "error", "pog0")
                self.pow_pending = False

            await asyncio.sleep(0)

        self.dqn.save(self._dqn_model_path())

    # ---- SEAL-1 ------------------------------------------------------------
    def _cell_ok(self, w):
        try:
            c = (safe_int(w[0]), safe_int(w[1]), safe_int(w[2]))
        except (TypeError, IndexError, ValueError):
            return None
        n = self.size
        return c if (0 <= c[0] < n and 0 <= c[1] < n and 0 <= c[2] < n) else None

    def _strip_seals(self):
        """Keep the map equal to the maze the node really enforces."""
        try:
            self._smart.clear_cache()
        except Exception:
            pass
        if not self.maze or not self._maze_consistent():
            return
        if self._seal_mode == "enforced":
            for c in self.sealed_cells:
                self.maze[c[2]][c[1]][c[0]] = 1
                self.local_walls.add(c)
        else:
            for c in self.sealed_cells:
                if c not in self.local_walls and self.maze[c[2]][c[1]][c[0]] == 1:
                    self.maze[c[2]][c[1]][c[0]] = 0      # a "seal" is an open corridor on the node's real maze

    def _note_sealed(self, lst):
        for w in lst or ():
            c = self._cell_ok(w)
            if c is not None:
                self.sealed_cells.add(c)
        self._strip_seals()

    def _note_opened(self, lst):
        if self._seal_mode != "enforced":
            return              # node keeps its static maze: an "opened" wall is still a wall
        for w in lst or ():
            c = self._cell_ok(w)
            if c is not None and self._maze_consistent():
                self.maze[c[2]][c[1]][c[0]] = 0
                self.sealed_cells.discard(c)
                self.local_walls.discard(c)

    def _set_seal_mode(self, mode):
        if self._seal_mode == mode:
            return
        self._seal_mode = mode
        if mode == "cosmetic":
            log(f"{_c(GRN, 'Seal probe')}: node accepted a move into a reported-sealed cell — seals/opens are cosmetic, ignoring them", "info", "pog0")
        else:
            log(f"{_c(YLW, 'Seal probe')}: node blocked a reported-sealed cell — seals/opens are enforced here", "info", "pog0")
        self._strip_seals()

    def _seal_sync_unsafe(self):
        """get_maze_state 'repairs' a position/goal that sits on a reported seal by teleporting it to the
        nearest open cell and SAVING that. Don't ask while standing on one (unless seals are enforced)."""
        if self._seal_mode == "enforced":
            return False
        return bool((self.current and tuple(self.current) in self.sealed_cells)
                    or (self.goal and tuple(self.goal) in self.sealed_cells))

    def _maze_consistent(self):
        m, n = self.maze, self.size
        try:
            return bool(m) and len(m) == n and len(m[0]) == n and len(m[0][0]) == n
        except (TypeError, IndexError):
            return False

    def _goal_unreachable(self):
        """Flood-fill the miner's own map: True when the goal is walled off from us."""
        try:
            if not self.goal or not self.current or not self._maze_consistent():
                return False
            m, n, kw = self.maze, self.size, self.local_walls
            g, s = tuple(self.goal), tuple(self.current)
            if m[g[2]][g[1]][g[0]] == 1:
                return True
            # SMART-1: cached goal field answers this in O(1) after the
            # first BFS of the round instead of a flood-fill every 4 steps.
            try:
                return self._smart.goal_distance(m, s, g, kw) is None
            except Exception:
                pass
            seen = {s}
            q = deque([s])
            while q:
                cx, cy, cz = q.popleft()
                if (cx, cy, cz) == g:
                    return False
                for dx, dy, dz in DIR_OFFSETS:
                    nx, ny, nz = cx + dx, cy + dy, cz + dz
                    if 0 <= nx < n and 0 <= ny < n and 0 <= nz < n:
                        c = (nx, ny, nz)
                        if c not in seen and m[nz][ny][nx] == 0 and c not in kw:
                            seen.add(c)
                            q.append(c)
            return True
        except (TypeError, IndexError, KeyError):
            return False

    def _solve_relocated(self, sol_ack):
        """A wall hit never moves the miner. A different size/position in the solve reply
        means the ghost caught us during the wall-hit move and the node relocated us."""
        try:
            ns = sol_ack.get("size")
            if ns is not None and safe_int(ns, self.size) != self.size:
                return True
            pos = sol_ack.get("position")
            if pos and self.current and tuple(pos) != tuple(self.current):
                return True
        except (TypeError, ValueError):
            pass
        return False

    def _adopt_solve_maze(self, sol_ack):
        """Replace our map with the node's authoritative one from wall_hit_solved."""
        try:
            m = sol_ack.get("maze")
            n = safe_int(sol_ack.get("size"), 0)
            if m and n and len(m) == n and len(m[0]) == n and len(m[0][0]) == n:
                self.maze = m
                self._strip_seals()
                # forget learned walls the authoritative map says are not walls
                self.local_walls = {w for w in self.local_walls
                                    if 0 <= w[0] < n and 0 <= w[1] < n and 0 <= w[2] < n and m[w[2]][w[1]][w[0]] == 1}
        except (TypeError, IndexError, ValueError):
            pass

    async def _recover_map(self, why):
        now = time.time()
        if now - self._last_map_recover < 3.0:
            await asyncio.sleep(0.2)
            return False
        self._last_map_recover = now
        log(f"{_c(YLW, 'Map recovery')} ({why}) — dropping learned walls/plan/history and resyncing", "warning", "pog0")
        self.local_walls.clear()
        self._pos_history.clear()
        self._visited_recent.clear()
        self._plan.invalidate(); self._smart.invalidate()
        self._random_move_cooldown = 0
        self._oscillation_detected = 0
        self._same_pos_count = 0
        # MUT-GOAL-1: a resync with the same mut key must not loop
        # forever on a trapped frozen map -- force a rebuild (the
        # current-pos escape in _mut_frozen_maze then applies).
        self._mut_applied_key = None
        await self._request_state_sync_wait()
        return True

    def _smart_move(self, known, forbidden):
        """SMART-1: cached-field shortest path + exact R64 ghost-speed
        lookahead. Returns (-1, None) to fall back to the classic chain."""
        try:
            if not self.maze or not self.current or not self.goal or self.current == self.goal:
                return -1, None
            inten = min(max(float(getattr(self, "_cpu_intensity", 0.5)), 0.0), 1.0)
            return self._smart.next_move(
                self.maze, self.current, self.goal, self.ghost, self.size,
                getattr(self, "growthcount", 0), known, forbidden, inten)
        except Exception as e:
            log(f"Smart planner failed ({type(e).__name__}: {e}) — classic planner", "warning", "pog0")
            try:
                self._smart.invalidate()
            except Exception:
                pass
            return -1, None

    def _lookahead_move(self, known, forbidden):
        """LOOKAHEAD-1: when the ghost is close, plan against an exact model of
        it (joint miner/ghost search) and commit to the plan. The CPU slider
        sets the search budget, so more CPU = deeper, safer plans (instead of
        hashing/training that never changed a reward). Returns (-1, None) when
        not applicable or no ghost-safe route was found -> caller falls back to
        the classic A*/BFS chain."""
        try:
            if (not self.ghost or self.size <= 5 or not self.maze or not self.current
                    or not self.goal or self.current == self.goal):
                self._plan.invalidate(); self._smart.invalidate()
                return -1, None
            gd = (abs(self.current[0] - self.ghost[0]) + abs(self.current[1] - self.ghost[1])
                  + abs(self.current[2] - self.ghost[2]))
            committed = bool(self._plan.states) and self._plan.goal == tuple(self.goal)
            if gd > max(6, int(self.size)) and not committed:
                return -1, None
            inten = min(max(float(getattr(self, "_cpu_intensity", 0.5)), 0.0), 1.0)
            return self._plan.next_move(
                self.maze, self.current, self.goal, self.ghost, known, forbidden,
                int(2000 + 20000 * inten), 0.08 + 0.40 * inten)
        except Exception as e:
            log(f"Lookahead failed ({type(e).__name__}: {e}) — classic planner", "warning", "pog0")
            try:
                self._plan.invalidate(); self._smart.invalidate()
            except Exception:
                pass
            return -1, None

    def _mut_capture_base(self, seed_hex=None):
        """Snapshot the drawn base maze + seed before seals/mutation touch
        self.maze. Same seed+size keeps the first (pure) snapshot."""
        try:
            seed = None
            if seed_hex:
                sh = str(seed_hex)
                if sh.startswith(("0x", "0X")):
                    sh = sh[2:]
                seed = bytes.fromhex(sh)
            if not self.maze or not self.size or len(self.maze) != self.size:
                if seed:
                    self._mut_seed = seed
                return
            if self._mut_base_flat and self._mut_base_size == self.size                     and (not seed or seed == self._mut_seed):
                if seed and not self._mut_seed:
                    self._mut_seed = seed
                return  # keep pure base; self.maze may be frozen/sealed
            n = self.size
            self._mut_base_flat = bytes(
                1 if self.maze[z][y][x] else 0
                for z in range(n) for y in range(n) for x in range(n))
            self._mut_base_size = n
            if seed:
                self._mut_seed = seed
        except Exception:
            pass

    def _mut_clear(self):
        self._mut_epoch = None
        self._mut_applied_key = None

    def _mut_apply(self, fields):
        """Apply mut_* fields: rebuild frozen maze on epoch change so the
        existing ghost-aware planner replans on it; V2 signing follows."""
        if not fields:
            return
        self._mut_epoch = fields["epoch"]
        self._mut_entropy_height = fields["entropy_height"]
        key = (fields["epoch"], fields["entropy_hash"], fields["protected_z"],
               fields["start_pos"], fields.get("goal_pos"),
               tuple(self.current) if self.current else None,
               self.growthcount, self.size)
        if key == self._mut_applied_key:
            return
        if not self._mut_base_flat or self._mut_base_size != self.size \
                or not self._mut_seed or not self.maze:
            log("[MUT] mut fields but no base maze/seed captured — resyncing", "warning", "pog0")
            self._mut_applied_key = None
            return
        start = fields["start_pos"] or tuple(self.current or (0, 0, 0))
        self.maze = _mut_frozen_maze(
            self._mut_base_flat, self.size, self._mut_seed,
            fields["entropy_hash"], fields["epoch"], self.growthcount,
            fields["protected_z"], start,
            goal_pos=fields.get("goal_pos") or (tuple(self.goal) if self.goal else None),
            current_pos=tuple(self.current) if self.current else None)
        self._mut_applied_key = key
        self.local_walls.clear()
        self.sealed_cells = set()
        self._probe_cell = None
        self._visited_recent.clear()
        try:
            self._plan.invalidate(); self._smart.invalidate()
        except Exception:
            pass
        log(f"[MUT] epoch={fields['epoch']} entropy_h={fields['entropy_height']} "
            f"protected_z={fields['protected_z']} frozen maze applied", "info", "pog0")

    def _reset_state(self):
        self._plan.invalidate(); self._smart.invalidate()
        self.sealed_cells = set()
        self._probe_cell = None
        self.local_walls.clear()
        self._visited_recent.clear()
        self._pos_history.clear()
        self._oscillation_detected = 0
        self._random_move_cooldown = 0
        self._stuck_counter = 0
        self._consecutive_wall_hits = 0
        self.ghost = None
        self.steps = 0
        self.accepted = 0
        self.attempts = 0
        self._last_move_time = time.time()
        self.pow_pending = False

    async def _handle_draw_challenge(self, data):
        """GIVE-CHECK: draw the node's tiny sample maze locally via
        _local_gen_dense (executor, so the message loop never stalls)
        and reply draw_response. Any failure is logged only; mining
        continues exactly as before."""
        try:
            size = int(data.get("size") or 0)
            seed_hex = data.get("seed_hex") or ""
            # Refuse oversized/malformed challenges: a hostile or buggy
            # node must not make the miner burn CPU on a huge maze.
            if not (5 <= size <= 10) or len(str(seed_hex)) != 64:
                log(f"[GIVE-CHECK] ignoring draw_challenge size={size} seed_len={len(str(seed_hex))}", "warning", "net0")
                return
            bytes.fromhex(str(seed_hex))
            expiry = data.get("expiry")
            if expiry is not None and time.time() > float(expiry):
                log("[GIVE-CHECK] ignoring expired draw_challenge", "warning", "net0")
                return
            _t0 = time.time()
            _lg = await asyncio.get_event_loop().run_in_executor(
                None, _local_gen_dense, str(seed_hex), size,
                int(data.get("density_ppm", 350000)), int(data.get("turb_ppm", 0)))
            if _lg is None:
                log("[GIVE-CHECK] local draw failed (generation returned None)", "warning", "net0")
                return
            _dense, _root = _lg
            _resp = _gc_build_draw_response(data, self.miner_id, _dense, _root)
            if _resp is None:
                log("[GIVE-CHECK] local draw failed (bad challenge fields)", "warning", "net0")
                return
            if self.ws:
                await self.ws.send(json.dumps(_resp))
            log(f"[GIVE-CHECK] draw_response sent size={size} root={_root[:12]}.. cells={len(_resp['cells'])} in {(time.time()-_t0)*1000:.0f}ms", "info", "net0")
        except Exception as _e:
            log(f"[GIVE-CHECK] draw_challenge handling failed: {_e}", "warning", "net0")

    async def _handle_produce_block(self, data):
        _bid = (data.get("block") or {}).get("id", data.get("height"))
        self._signing_block_ids.add(_bid)
        try:
            try:
                block = data.get("block") or {
                    "id": data.get("height"), "phash": data.get("prev_hash"),
                    "winner": self.miner_id, "miners": data.get("miners", []),
                    "tx_hashes": data.get("pending_txs", []),
                    "lottery_proof": data.get("lottery_proof", {}), "timestamp": time.time(), "nonce": 0,
                }
                # IDEA5-MAZE-KEY-BINDING-1: sign with the maze key so
                # producer_pub == attestation pubkey == maze_id.
                if not self.mazepriv or not self.mazepub:
                    log(f"{_c(RED, 'Cannot sign block: no maze key configured')}", "error", "sys0")
                    return
                block["producer_pub"] = self.mazepub
                block["hash"] = hashlib.sha256(canonical_json_bytes(
                    {k: v for k, v in block.items() if k not in ("hash", "signature", "pqc_signature", "finalized")}
                )).hexdigest()
                # SIGN-LATENCY-1: ECDSA is ~0.6ms; sign inline on the
                # event loop instead of queueing behind GIL-busy
                # threads in an executor (measured 100x worse median).
                block["signature"] = sign_bytes(self.mazepriv, bytes.fromhex(block["hash"]))
                _att_sz = (block.get("maze_attestation") or {}).get("size", "?")
                log(f"[IDEA5-MAZE-KEY-BINDING-1] signed block #{block.get('id')} with maze key (att size={_att_sz})", "info", "sys0")
                if self.pqc_priv:
                    loop = asyncio.get_event_loop()
                    pqc_sig = await loop.run_in_executor(self._pqc_executor, pqc_sign, self.pqc_priv, bytes.fromhex(block["hash"]))
                    block["pqc_signature"] = pqc_sig.hex()
                _payload = json.dumps({"type": "block_signed", "miner_id": self.miner_id, "block": block})
                self._signed_block_cache = {block.get("id"): _payload}
                await self.ws.send(_payload)
                # BLOCK-CONFIRM-1: sending is NOT mining. Record the
                # submission with the pre-send balance; confirmation happens
                # in the block_height_update handler via _reconcile_…
                # (balance growth >= reward once the chain advances past it).
                # A failed send (exception above) never records.
                b_id = block.get("id", self.block_id)
                reward = int(block.get("reward", 0))
                fees = int(block.get("total_fees", 0))
                self._pending_block = {"id": b_id, "reward": reward,
                                       "fees": fees,
                                       "balance_at_submit": self.balance,
                                       "sent_at": time.time()}
                self.total_blocks_submitted += 1
                log(
                    f"Block #{b_id} signed & submitted "
                    f"(reward={reward/1_000_000:.6f} MCX, awaiting node acceptance)",
                    "info", "sys0",
                )
                await self.fetch_balance()
            except Exception as e:
                log(f"Block signing failed: {e}", "error", "sys0")

        finally:
            self._signing_block_ids.discard(_bid)

    async def handle_message(self, data):
        self.last_message_time = time.time()
        msg_type = data.get("type")

        if msg_type == "produce_block":
            # SIGN-LATENCY-1: never queue a sign request behind a slow
            # serial handler (local-gen await, mut rebuild) in the recv
            # loop. Same pattern as draw_challenge. Duplicate retries
            # for a block already signed resend the cached payload at
            # once instead of re-signing serially (log showed the same
            # miner/block late-signing repeatedly seconds apart).
            _blk = data.get("block") or {}
            _bid = _blk.get("id", data.get("height"))
            _cached = getattr(self, "_signed_block_cache", {}).get(_bid)
            if _cached is not None and self.ws:
                asyncio.create_task(self.ws.send(_cached))
                return
            if _bid in getattr(self, "_signing_block_ids", ()):
                return  # in flight; its send covers this retry
            _t = asyncio.create_task(self._handle_produce_block(data))
            self._sign_task = _t
            return

        if msg_type == "maze_init":
            self.block_id = data["block_id"]
            self.size = data["size"]
            _prev_maze, _prev_root = self.maze, getattr(self, "_maze_root", None)
            self.maze = _maze_from_wire(data["maze"], data.get("size"))
            _init_same = bool(data.get("maze_root") and data.get("maze_root") == _prev_root
                              and _prev_maze and len(_prev_maze) == int(data.get("size") or 0))
            if _init_same:
                self.maze = _prev_maze  # MINER-CACHE-1: reconnect, same maze
            self.start = tuple(data["start"])
            self.current = self.start
            self.goal = tuple(data["goal"])
            self.difficulty = data.get("difficulty", 1.0)
            self.round_active = True
            self.steps = 0
            self.accepted = 0
            self.attempts = 0
            self._reset_state()
            self.needs_reinit = False
            if data.get("growthcount") is not None:
                self.growthcount = safe_int(data["growthcount"], self.growthcount)
            if data.get("movenonce") is not None:
                self.movenonce = safe_int(data["movenonce"], self.movenonce)
            self.ghost = tuple(data["ghost"]) if data.get("ghost") and self.size > 5 else None
            self._maze_root = data.get("maze_root")
            # R63: generate the maze locally from the seed the
            # node sent, verify against the node-sent maze_root, fall back
            # to the node-sent maze on any mismatch/failure.
            if not _init_same and getattr(self, "local_gen_enabled", True) and data.get("seed_hex"):
                await self._send_drawing(True, self.size)
                try:
                    _lg_t0 = time.time()
                    _lg = await asyncio.get_event_loop().run_in_executor(
                        None, _local_gen_dense, data["seed_hex"], self.size,
                        int(data.get("density_ppm", 500000)),
                        int(data.get("turb_ppm", 0)))
                    _lg_dt = time.time() - _lg_t0
                    if _lg is not None:
                        _lg_maze, _lg_root = _lg
                        self._local_gen_stats["generated"] += 1
                        if _lg_root == self._maze_root:
                            self.maze = _lg_maze
                            self._local_gen_stats["matched"] += 1
                            log(f"[LOCAL-GEN] maze_init size={self.size} root MATCH {_lg_root[:12]}.. took {_lg_dt:.1f}s — using LOCAL maze", "info", "pog0")
                        else:
                            self._local_gen_stats["mismatch"] += 1
                            log(f"[LOCAL-GEN] maze_init size={self.size} root MISMATCH local={_lg_root[:12]}.. node={str(self._maze_root)[:12]}.. took {_lg_dt:.1f}s — using node-sent maze", "error", "pog0")
                    else:
                        self._local_gen_stats["failed"] += 1
                        log("[LOCAL-GEN] maze_init local generation returned None — using node-sent maze", "warning", "pog0")
                except Exception as _lge:
                    self._local_gen_stats["failed"] += 1
                    log(f"[LOCAL-GEN] maze_init local generation failed ({_lge}) — using node-sent maze", "error", "pog0")
                finally:
                    await self._send_drawing(False, self.size)
            self._mut_capture_base(data.get("seed_hex"))
            # MINER-NONCE-STUCK-1: init without mut_* means no epoch
            # state for this row; a stale epoch kept from a previous
            # maze incarnation would sign V2 moves rejected forever.
            _mf_init = _mut_fields(data)
            if _mf_init:
                self._mut_apply(_mf_init)
            else:
                self._mut_clear()
            if data.get("sealed_walls") and self.maze:
                self._note_sealed(data["sealed_walls"])
            if data.get("opened_walls") and self.maze:
                self._note_opened(data["opened_walls"])
            await self.request_state_sync()
            if self.nav_task and not self.nav_task.done():
                self.nav_task.cancel()
            self.nav_task = asyncio.create_task(self.navigate())

        elif msg_type == "maze_state":
            state = data.get("state", {}) or {}
            for key in ("current", "position"):
                if state.get(key):
                    self.current = tuple(state[key])
            if state.get("goal"):
                self.goal = tuple(state["goal"])
            if state.get("block_id"):
                self.block_id = state["block_id"]
            if state.get("difficulty"):
                self.difficulty = state["difficulty"]
            if state.get("movenonce") is not None:
                self.movenonce = safe_int(state["movenonce"], self.movenonce)
            if state.get("growthcount") is not None:
                self.growthcount = safe_int(state["growthcount"], self.growthcount)
            if state.get("size") is not None:
                self.size = safe_int(state["size"], self.size)
            if state.get("ghost") and self.size > 5:
                self.ghost = tuple(state["ghost"])
            else:
                self.ghost = None
            if state.get("maze"):
                _old, _old_n = self.maze, self.size
                _root = state.get("mazeroot")
                _new_maze = _maze_from_wire(state["maze"], state.get("size"))
                _same = bool(_root and _root == self._maze_root and _old and len(_old) == len(_new_maze))
                # R63: generate the grown maze locally from the
                # seed the node sent, verify against the node-sent mazeroot,
                # fall back to the node-sent maze on any mismatch/failure.
                if _same and _old and len(_old) == int(state.get("size", self.size) or 0):
                    # MINER-CACHE-1: same root as the maze already in
                    # hand -- a resync must not regenerate a giant
                    # maze. Keep the local maze; position/nonce above
                    # are already adopted.
                    _new_maze = _old
                elif getattr(self, "local_gen_enabled", True) and state.get("seed_hex"):
                    await self._send_drawing(True, state.get("size", self.size))
                    try:
                        _lg_t0 = time.time()
                        _lg = await asyncio.get_event_loop().run_in_executor(
                            None, _local_gen_dense, state["seed_hex"],
                            int(state.get("size", self.size)),
                            int(state.get("walldensityppm", 500000)),
                            int(state.get("turbulenceppm", 0)))
                        _lg_dt = time.time() - _lg_t0
                        if _lg is not None:
                            _lg_maze, _lg_root = _lg
                            self._local_gen_stats["generated"] += 1
                            if _root and _lg_root == _root:
                                _new_maze = _lg_maze
                                self._local_gen_stats["matched"] += 1
                                log(f"[LOCAL-GEN] maze_state size={state.get("size")} root MATCH {_lg_root[:12]}.. took {_lg_dt:.1f}s — using LOCAL maze", "info", "pog0")
                            else:
                                self._local_gen_stats["mismatch"] += 1
                                log(f"[LOCAL-GEN] maze_state size={state.get("size")} root MISMATCH local={_lg_root[:12]}.. node={str(_root)[:12]}.. took {_lg_dt:.1f}s — using node-sent maze", "error", "pog0")
                        else:
                            self._local_gen_stats["failed"] += 1
                            log("[LOCAL-GEN] maze_state local generation returned None — using node-sent maze", "warning", "pog0")
                    except Exception as _lge:
                        self._local_gen_stats["failed"] += 1
                        log(f"[LOCAL-GEN] maze_state local generation failed ({_lge}) — using node-sent maze", "error", "pog0")
                    finally:
                        await self._send_drawing(False, state.get("size", self.size))
                self.maze = _new_maze
                self.size = state.get("size", self.size)
                if _root:
                    self._maze_root = _root
                if not _same:
                    self.sealed_cells = set()          # a different maze: whatever was sealed is gone
                elif self._seal_mode != "enforced" and self._maze_consistent():
                    # same maze: a cell that was open and is now a wall in the reply is a reported seal
                    n = self.size
                    for z in range(n):
                        for y in range(n):
                            for x in range(n):
                                if self.maze[z][y][x] == 1 and _old[z][y][x] == 0 and (x, y, z) not in self.local_walls:
                                    self.sealed_cells.add((x, y, z))
                self._mut_capture_base(state.get("seed_hex"))
                self._strip_seals()
            _mf_state = _mut_fields(data)
            if _mf_state:
                self._mut_apply(_mf_state)
            else:
                self._mut_clear()
            self._sync_event.set()
            # R35 M3: a sync reply can restart movement -- if the nav
            # task died, start navigate() (guarded against duplicates).
            if self.round_active and self.maze and self.current != self.goal:
                if self.nav_task is None or self.nav_task.done():
                    log(f"Nav task died while round_active -- restarting navigate (maze_state)", "warning", "pog0")
                    self.nav_task = asyncio.create_task(self.navigate())

        elif msg_type == "maze_move_ack":
            # R24 (choke fix): a stale ack must not resolve the
            # in-flight move wait. Only an ack with no movenonce,
            # or one matching the nonce of the move just sent,
            # releases pending_ack. State adoption below is unchanged.
            _ack_nonce = data.get("movenonce")
            _sent_nonce = getattr(self, "sent_nonce", None)
            # MINER-NONCE-STUCK-1: a rejection ack may stamp the DB
            # nonce (sent-1, e.g. 0 on a fresh row) instead of the
            # sent nonce; discarding it hid the rejection reason and
            # wedged the miner in move-timeout/reconnect loops.
            if (_ack_nonce is None or _ack_nonce == _sent_nonce
                    or (not data.get("success") and _sent_nonce is not None
                        and _ack_nonce == _sent_nonce - 1)):
                if self.pending_ack and not self.pending_ack.done():
                    self.pending_ack.set_result(data)
            else:
                log(f"Stale maze_move_ack ignored (movenonce={_ack_nonce}, sent_nonce={getattr(self, 'sent_nonce', None)})", "debug", "pog0")
            if data.get("success"):
                # R30: adopt movenonce monotonically from any maze_move_ack,
                # even a late one whose pending_ack is already cancelled
                # (the move timed out but the node accepted it). The ack's
                # movenonce is a DB nonce the node stamped, so max() can
                # never overshoot the DB. Without this the miner resends
                # the timed-out nonce and gets a -1 desync rejection.
                if data.get("movenonce") is not None:
                    try:
                        self.movenonce = max(self.movenonce, safe_int(data["movenonce"], self.movenonce))
                    except Exception:
                        pass
                st = data.get("state", {}) or {}
                if not (st.get("caught") or st.get("shrink")):
                    self._mut_apply(_mut_fields(data))
                is_transition = st.get("caught") or st.get("shrink")
                if not is_transition:
                    for key in ("current", "position"):
                        if st.get(key):
                            self.current = tuple(st[key])
                    if st.get("newgoal"):
                        self.goal = tuple(st["newgoal"])
                        if st.get("newspawn"):
                            self.current = tuple(st["newspawn"])
                    if st.get("goal"):
                        self.goal = tuple(st["goal"])
                    if st.get("difficulty"):
                        self.difficulty = st["difficulty"]
                if data.get("ghost") and self.size > 5:
                    self.ghost = tuple(data["ghost"])
                elif self.size <= 5:
                    self.ghost = None
                if data.get("sealed_walls") and self.maze:
                    self._note_sealed(data["sealed_walls"])
                if data.get("opened_walls") and self.maze:
                    self._note_opened(data["opened_walls"])
                _shrink_size = st.get("newsize") or data.get("size") or st.get("size")
                if (st.get("shrink") or data.get("shrink") or data.get("ghost_caught")) and (_shrink_size or data.get("maze") or data.get("start") or st.get("newspawn")):
                    log(f"{_c(RED, 'Ghost caught you!')} Maze shrunk to {_shrink_size}\u00b3", "warning", "pog0")
                    if _shrink_size:
                        self.size = safe_int(_shrink_size, self.size)
                    if data.get("maze"):
                        self.maze = _maze_from_wire(data["maze"], data.get("size") or self.size)
                    if data.get("start") or st.get("newspawn"):
                        self.current = tuple(data.get("start") or st["newspawn"])
                    if data.get("goal") or st.get("newgoal"):
                        self.goal = tuple(data.get("goal") or st["newgoal"])
                    if data.get("growthcount") is not None:
                        self.growthcount = safe_int(data["growthcount"], self.growthcount)
                    if data.get("movenonce") is not None:
                        # R30: monotonic (see the adoption above) — a stale
                        # shrink ack must not move the nonce backwards.
                        self.movenonce = max(self.movenonce, safe_int(data["movenonce"], self.movenonce))
                    self._mut_capture_base(data.get("seed_hex"))
                    _mf = _mut_fields(data)
                    if _mf:
                        self._mut_applied_key = None
                        self._mut_apply(_mf)
                    else:
                        self._mut_clear()
            elif not data.get("success"):
                # MINER-NONCE-STUCK-1: adopt current epoch from a
                # rejection ack; with none carried, drop the stale
                # epoch so the retry signs V1 and resyncs.
                _mf_rej = _mut_fields(data)
                if _mf_rej:
                    self._mut_apply(_mf_rej)
                elif data.get("code") in ("mut_epoch_mismatch", "sig_fail_resync"):
                    self._mut_clear()
                if data.get("code") == "maze_repaired" or (data.get("maze") and data.get("start") and data.get("goal")):
                    # Self-heal ack (success=false): adopt healed maze/start/goal
                    # immediately; ignoring it left miner planning in old maze.
                    _st = data.get("state", {}) or {}
                    _sz = _st.get("newsize") or data.get("size") or _st.get("size")
                    if _sz:
                        self.size = safe_int(_sz, self.size)
                    if data.get("maze"):
                        self.maze = _maze_from_wire(data["maze"], _sz or self.size)
                    if data.get("start") or _st.get("newspawn"):
                        self.current = tuple(data.get("start") or _st["newspawn"])
                    if data.get("goal") or _st.get("newgoal"):
                        self.goal = tuple(data.get("goal") or _st["newgoal"])
                    if data.get("growthcount") is not None:
                        self.growthcount = safe_int(data["growthcount"], self.growthcount)
                    # MINER-NONCE-STUCK-1: ack top movenonce is the
                    # SENT nonce; repair consumed no nonce, so adopt
                    # the DB nonce from state/new_movenonce exactly.
                    _db_nonce = _st.get("new_movenonce")
                    if _db_nonce is None:
                        _db_nonce = _st.get("movenonce")
                    if _db_nonce is None:
                        _db_nonce = data.get("new_movenonce")
                    if _db_nonce is not None:
                        self.movenonce = safe_int(_db_nonce, self.movenonce)
                    self._mut_capture_base(data.get("seed_hex"))
                    _mf = _mut_fields(data)
                    if _mf:
                        self._mut_applied_key = None
                        self._mut_apply(_mf)
                    else:
                        self._mut_clear()
                    log("Maze repaired by node — healed maze adopted", "warning", "pog0")

        elif msg_type == "wall_hit" or msg_type == "wall_hit_solved":
            # R24: same stale-ack guard as maze_move_ack above.
            # R28: also accept sent_nonce - 1 -- a wall-hit reply carries
            # the attempted nonce and the solve reply stamps the DB nonce,
            # which is one behind the last sent move nonce (a wall hit
            # consumes no nonce).
            _ack_nonce = data.get("movenonce")
            _sent = getattr(self, "sent_nonce", None)
            if _ack_nonce is None or _ack_nonce == _sent or (_sent is not None and _ack_nonce == _sent - 1):
                if self.pending_ack and not self.pending_ack.done():
                    self.pending_ack.set_result(data)
            else:
                log(f"Stale {msg_type} ignored (movenonce={_ack_nonce}, sent_nonce={getattr(self, 'sent_nonce', None)})", "debug", "pog0")
            # R30: adopt movenonce monotonically from a wall_hit_solved
            # reply (its movenonce is the DB nonce the node stamped),
            # even if the pending_ack is already cancelled. NOT from a
            # plain wall_hit reply — that carries the ATTEMPTED nonce,
            # one ahead of the DB, and adopting it would put the miner
            # one ahead.
            if msg_type == "wall_hit_solved" and data.get("movenonce") is not None:
                try:
                    self.movenonce = max(self.movenonce, safe_int(data["movenonce"], self.movenonce))
                except Exception:
                    pass

        elif msg_type == "balance":
            old = self.balance
            self.balance = data.get("balance", 0)
            if self.initial_balance is None:
                self.initial_balance = self.balance
            if self.balance != old:
                log(f"Balance updated: {_c(YLW, f'{self.balance/1_000_000:,.6f} MCX | {format_m_rate(self.m_rate())}')}", "info", "sys0")

        elif msg_type == "block_height_update":
            h = data.get("height")
            if h is not None:
                self.block_id = h
            # BLOCK-CONFIRM-1: reconcile a pending submission against node
            # truth (no invented ack type — height + balance are actual
            # server behavior). Confirmed blocks increment the mined
            # counter and booked earnings; orphaned/rejected ones never do.
            try:
                _upd_id = data.get("block_id", h)
                _cf, _cr = _reconcile_block_submission(
                    getattr(self, "_pending_block", None), _upd_id,
                    getattr(self, "balance", None))
            except Exception:
                _cf, _cr = None, "reconcile-error"
            if _cf is True:
                _pb = self._pending_block
                self._pending_block = None
                self.total_blocks_mined += 1
                self.total_mcx_earned += int(_pb.get("reward", 0))
                self.total_fees_earned += int(_pb.get("fees", 0))
                log(
                    f"{_c(GRN+BLD, '★ BLOCK CONFIRMED ★')} Block #{_pb.get('id')} "
                    f"accepted by node "
                    f"(session confirmed: {self.total_mcx_earned/1_000_000:.6f} MCX, "
                    f"blocks: {self.total_blocks_mined})",
                    "success", "sys0",
                )
            elif _cf is False:
                _pb = self._pending_block
                self._pending_block = None
                log(f"Block #{_pb.get('id')} NOT accepted by node ({_cr}) — "
                    f"not counted", "warning", "sys0")

        elif msg_type == "draw_challenge":
            # GIVE-CHECK: background task so acks/moves never wait
            # on the (tiny) local draw.
            _t = asyncio.create_task(self._handle_draw_challenge(data))
            self._draw_task = _t

        elif msg_type == "draw_result":
            log(f"[GIVE-CHECK] draw {'PASS' if data.get('accepted') else 'FAIL'} ({data.get('reason')})", "info", "net0")

        elif msg_type == "slow_down":
            # GIVE-CHECK load shed: like a rate limit, never a move
            # ack (pending_ack is left for its own timeout/retry).
            # REG-BUSY-1: registration queue/busy is not a move rate
            # limit -- do not pace moves for it.
            if not (data.get("queued") or "registration" in str(data.get("message") or "").lower()):
                self._note_rate_limited()
            _now = time.time()
            if _now - getattr(self, "_gc_slow_last_log", 0.0) >= 30.0:
                self._gc_slow_last_log = _now
                log(f"[GIVE-CHECK] node slow_down: {data.get('message')} retry_after_ms={data.get('retry_after_ms')}", "warning", "net0")

        elif msg_type == "error":
            # POLISH-2: an "error" reply is never a move ack —
            # resolving pending_ack with it let a stray error
            # (e.g. a rate-limit reply to a concurrent ping)
            # hijack the in-flight move wait, causing phantom
            # rejections + resync storms. The move wait times out
            # on its own if the move itself was refused. Log
            # throttled (once per 30 s) so a sustained error
            # storm does not spam the log.
            _now = time.time()
            if _now - getattr(self, "_node_err_last_log", 0.0) >= 30.0:
                self._node_err_last_log = _now
                log(f"Node error: {data.get('message')}", "error", "sys0")
            if getattr(self, "_sync_waiting", False):
                # POLISH-3: an error arriving while a state sync
                # is waiting fails the sync fast instead of
                # burning the full 15 s MOVE_TIMEOUT.
                self._sync_error = data.get("message", "error")
                self._sync_event.set()

        elif msg_type == "peers":
            cache = _load_miner_peers()
            added = 0
            for p in (data.get("peers") or []):
                url = (p.get("url") or "").strip()
                if not url.startswith("ws") or url in cache:
                    continue
                cache[url] = {"last_seen": 0, "failures": 0, "node_id": p.get("node_id", "")}
                added += 1
            if added:
                _save_miner_peers(cache)
                log(f"Learned {added} new peer URL(s)", "info", "net0")



    def print_5min_status_box(self):
        uptime_sec = time.time() - self.session_start_time
        earned = self.total_mcx_earned
        blocks_won = self.total_blocks_mined
        box = format_5min_status_box(
            self.miner_id,
            uptime_sec,
            blocks_won,
            earned,
            self.balance,
            self.total_goals_reached,
            self.total_accepted_moves,
            self.total_attempted_moves,
            self.total_walls_solved,
            self.size,
            self.growthcount,
            self.difficulty,
            self.block_id,
            self.last_ping,
            self.m_rate()
        )
        print(box, flush=True)

    async def status_report_loop(self):
        while self.running:
            await asyncio.sleep(300)
            if self.running and self.registered:
                self.print_5min_status_box()

    async def heartbeat(self):
        while self.running:
            await asyncio.sleep(HEARTBEAT_INTERVAL)
            if self.ws and self.registered:
                try:
                    await self.ws.send(json.dumps({"type": "uptime_ping", "miner_id": self.miner_id, "uptime_seconds": int(time.time() - self.session_start_time)}))
                except (websockets.exceptions.ConnectionClosed, OSError):
                    pass

    def _stuck_reason(self):
        """R51-MINERSTOP-3: short human reason for a registered-but-idle
        miner, for the keepalive stuck watchdog. Pure apart from reads."""
        if getattr(self, "pow_pending", False):
            return "waiting on a wall-hit solve (pow_pending)"
        _nt = getattr(self, "nav_task", None)
        if _nt is None or _nt.done():
            if not getattr(self, "round_active", False):
                return "nav not running, no round active (round_active False) -- waiting for maze_init after re-registration"
            return "nav task not running while round_active"
        return "nav running but no accepted move recently"

    async def keepalive_monitor(self):
        while self.running:
            await asyncio.sleep(10)
            if self.ws and self.registered:
                if time.time() - self.last_message_time > IDLE_TIMEOUT:
                    try:
                        await self.ws.send(json.dumps({"type": "ping"}))
                    except (websockets.exceptions.ConnectionClosed, OSError):
                        await self.disconnect()
                if self.round_active and self.maze and self.current != self.goal:
                    if self.nav_task is None or self.nav_task.done():
                        # R35 M3: a dead nav task is never restarted by
                        # a state sync alone -- restart navigate() here
                        # (guarded: only when no nav task is running).
                        log(f"Nav task died while round_active -- restarting navigate", "warning", "pog0")
                        try:
                            await self.request_state_sync()
                        except Exception:
                            pass
                        if self.nav_task is None or self.nav_task.done():
                            self.nav_task = asyncio.create_task(self.navigate())
                elif self.maze and self.current != self.goal:
                    # R51-MINERSTOP-3: registered with a maze but no
                    # round active and no nav task -- e.g. waiting for
                    # maze_init after a re-registration. Do NOT restart
                    # nav here (no round to navigate); the recovery is
                    # the re-registration retry (240 s bound). Say why,
                    # repeatedly, so the stall is visible instead of
                    # just CPU lines: the governor hint alone is not
                    # enough, because a stuck miner can burn its whole
                    # CPU budget on D3QN training, which suppresses the
                    # CPU-below-target condition entirely.
                    _nt = getattr(self, "nav_task", None)
                    if _nt is None or _nt.done():
                        _key = self._cpu_idle_key()
                        _now = time.time()
                        _last_key = getattr(self, "_stuck_key", None)
                        _last_t = float(getattr(self, "_stuck_at", 0.0) or 0.0)
                        if _key != _last_key or (_now - _last_t) >= 120.0:
                            self._stuck_key = _key
                            self._stuck_at = _now
                            _age = _now - float(getattr(self, "_last_move_time", 0.0) or 0.0)
                            log(f"[R51-MINERSTOP] miner idle {max(_age, 0.0):.0f}s, no nav task -- {self._stuck_reason()}", "warning", "pog0")

    async def _start_pool(self):
        """Spawn + warm the worker processes in the background (PoW uses the
        thread path until they are ready)."""
        try:
            self._pool.start()
            await asyncio.wait_for(self._pool.warm(), timeout=60)
            if self._pool.usable():
                log(f"Worker pool ready: {self._pool.workers} processes (below-normal priority)", "info", "sys0")
            else:
                log("Worker pool failed to start — using threads", "warning", "sys0")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self._pool.broken = True
            log(f"Worker pool unavailable ({type(e).__name__}: {e}) — using threads", "warning", "sys0")

    async def run(self):
        log(f"Starting miner {_c(CYN, self.miner_id)}", "info", "sys0")
        log(f"CPU target {self.cpu_percent}% on {self._cpu_cores} cores (PoW up to x{self._cpu_max_pow}) — governor scales useful work, never the network pace",
            "info", "sys0")
        log(f"Compute: {self._agent_desc}; worker processes: "
            f"{self._pool.workers if self._pool is not None else 'off (threads)'}", "info", "sys0")
        if self._pool is not None and self._pool_task is None:
            self._pool_task = asyncio.create_task(self._start_pool())
        self.heartbeat_task = asyncio.create_task(self.heartbeat())
        self.balance_task = asyncio.create_task(self.balance_fetch_loop())
        self.keepalive_task = asyncio.create_task(self.keepalive_monitor())
        self.status_report_task = asyncio.create_task(self.status_report_loop())
        self._cpu_task = asyncio.create_task(self._cpu_governor_loop())
        if getattr(self, "node_mode", "auto") != "pinned":
            self._reroute_task = asyncio.create_task(self._reroute_monitor())
            log(f"Node mode {self.node_mode}: will reroute off a node at/over {NODE_MINER_CAP} miners to a roomier registry node", "info", "net0")
        else:
            log("Node mode pinned: staying on the chosen node even if it fills up", "info", "net0")

        while self.running:
            if not self.node_url:
                if getattr(self, "node_mode", "auto") != "pinned":
                    # Candidates exhausted: ask the registry again
                    # (bounded) before falling back to the saved list.
                    try:
                        _url, _detail = await asyncio.wait_for(
                            asyncio.to_thread(
                                lambda: _choose_registry_node(fetch=lambda: _fetch_registry_payload(
                                    timeout=REROUTE_FETCH_TIMEOUT_S, attempts=1))),
                            timeout=REROUTE_FETCH_TIMEOUT_S + 10.0)
                        self.node_url = _url
                        self._rerouted_at = time.time()
                        log(f"[REROUTE] registry pick after candidate exhaustion: {_url} ({_detail})", "warning", "net0")
                        continue
                    except Exception:
                        pass
                nodes = await discover_nodes(load_settings(), force_refresh=self._discovery_force_refresh)
                self._discovery_force_refresh = False
                if not nodes:
                    log("No node candidates available, retrying...", "warning", "net0")
                    await asyncio.sleep(10)
                    continue
                self._node_candidates = deque(nodes)
                self.node_url = self._node_candidates.popleft()
                log(f"Using node: {_c(CYN, self.node_url)}", "info", "net0")

            if getattr(self, '_recovery_done', False):
                self._recovery_done = False
                if _ws_is_open(self.ws) and self.registered:
                    log("Recovery connection active, resuming message loop", "info", "net0")
                    try:
                        active_ws = self.ws
                        async for msg in active_ws:
                            if not msg:
                                continue
                            try:
                                await self.handle_message(json.loads(msg))
                            except json.JSONDecodeError:
                                pass
                            except Exception as e:
                                log(f"Message error: {e}", "error", "net0")
                    except websockets.ConnectionClosed:
                        log(f"Connection closed, reconnecting...", "warning", "net0")
                    except Exception as e:
                        log(f"Loop error: {e}", "error", "net0")
                    finally:
                        if self.ws is active_ws:
                            await self.disconnect()
                            self._session_dropped = True
                            self.registered = False
                            self.round_active = False
                            self.pow_pending = False
                            if self.pending_ack and not self.pending_ack.done():
                                self.pending_ack.set_exception(ConnectionError("disconnected"))
                            if self.nav_task and not self.nav_task.done():
                                self.nav_task.cancel()
                                try:
                                    await self.nav_task
                                except (asyncio.CancelledError, Exception):
                                    pass
                            self.nav_task = None
                    await asyncio.sleep(self._reconnect_delay())
                    continue

            # A dropped live session refreshes the candidate list
            # (saved node + node_list.py) before reconnecting. The node
            # just dropped stays first (same-node resume); the refreshed
            # deque holds the other candidates.
            if self.node_url and getattr(self, "_session_dropped", False):
                self._session_dropped = False
                if getattr(self, "_skip_drop_reroute", False):
                    self._skip_drop_reroute = False
                elif getattr(self, "node_mode", "auto") != "pinned":
                    try:
                        await self._reroute_on_drop()
                    except Exception:
                        pass
                _fresh = await discover_nodes(load_settings())
                if _fresh:
                    _cur = self.node_url
                    self._node_candidates = deque([u for u in _fresh if u != _cur])

            # R51-MINERSTOP-1: a recovery reconnect owns the
            # (re)connect while it is alive. _recovery_done is
            # set only after register() returns, and register()
            # waits up to 240 s for maze_init -- without this,
            # run() wakes from its reconnect backoff after ~5 s,
            # calls connect(), and closes the recovery's live,
            # registered socket (connect() closes self.ws first),
            # killing the in-flight registration. Poll until the
            # recovery task finishes, then loop: a successful
            # recovery takes the _recovery_done branch above; a
            # failed one lets run() reconnect itself below.
            _rt = getattr(self, "_recovery_task", None)
            if _rt is not None and not _rt.done():
                await asyncio.sleep(1.0)
                continue
            if not await self.connect(self.node_url):
                _record_peer_fail(self.node_url)
                self.reconn_attempts += 1
                if self.reconn_attempts > MAX_RECONNECT:
                    log(f"Giving up on {self.node_url}, trying next...", "warning", "net0")
                    # Refresh candidates before moving on, and do not
                    # re-queue the node that just failed MAX_RECONNECT
                    # times.
                    _failed_url = self.node_url
                    _fresh = await discover_nodes(load_settings())
                    _fresh = [u for u in _fresh if u != _failed_url]
                    if _fresh:
                        self._node_candidates = deque(_fresh)
                    self.node_url = self._node_candidates.popleft() if self._node_candidates else None
                    if self.node_url is None:
                        self._discovery_force_refresh = True
                    self.reconn_attempts = 0
                await asyncio.sleep(self._reconnect_delay())
                continue

            if await self.register():
                _record_peer_ok(self.node_url)
                self.registered = True
                self._reload_dqn_for_current_id()
                active_ws = self.ws
                try:
                    async for msg in active_ws:
                        if not msg:
                            continue
                        try:
                            await self.handle_message(json.loads(msg))
                        except json.JSONDecodeError:
                            pass
                        except Exception as e:
                            log(f"Message error: {e}", "error", "net0")
                except websockets.ConnectionClosed:
                    log(f"Connection closed, reconnecting...", "warning", "net0")
                except Exception as e:
                    log(f"Loop error: {e}", "error", "net0")
                finally:
                    if self.ws is active_ws:
                        await self.disconnect()
                        self._session_dropped = True
                        self.registered = False
                        self.round_active = False
                        self.pow_pending = False
                        if self.pending_ack and not self.pending_ack.done():
                            self.pending_ack.set_exception(ConnectionError("disconnected"))
                        if self.nav_task and not self.nav_task.done():
                            self.nav_task.cancel()
                            try:
                                await self.nav_task
                            except (asyncio.CancelledError, Exception):
                                pass
                        self.nav_task = None
                    else:
                        log("Old connection closed but recovery active, keeping new connection", "info", "net0")
            else:
                _reg_busy = bool(getattr(self, "_reg_busy", False))
                self._reg_busy = False
                log("Registration busy, retrying after node wait..." if _reg_busy else "Registration failed, retrying...", "warning", "net0")
                # R40-3: the failed registration's socket is still open
                # on the node (miner_websockets[miner_id] holds it).
                # Close it before retrying, or the re-register is
                # rejected as "already connected" from another device
                # - the old socket is this miner's own abandoned one.
                await self.disconnect()
                if _reg_busy:
                    # REG-BUSY-1: already waited retry_after; a busy
                    # node is not a dead peer -- no fail count, no
                    # extra backoff, retry registration now.
                    continue
                # A node that accepts TCP but never registers used to
                # pin the miner forever (no attempt counting here).
                # Count it like a connect failure and, past
                # MAX_RECONNECT, refresh candidates and move on.
                _record_peer_fail(self.node_url)
                self.reconn_attempts += 1
                if self.reconn_attempts > MAX_RECONNECT:
                    log(f"Giving up on {self.node_url} after {self.reconn_attempts} failed registrations, trying next candidate...", "warning", "net0")
                    _failed_url = self.node_url
                    _fresh = await discover_nodes(load_settings())
                    _fresh = [u for u in _fresh if u != _failed_url]
                    if _fresh:
                        self._node_candidates = deque(_fresh)
                    self.node_url = self._node_candidates.popleft() if self._node_candidates else None
                    if self.node_url is None:
                        self._discovery_force_refresh = True
                    self.reconn_attempts = 0
                await asyncio.sleep(self._reconnect_delay())
            await asyncio.sleep(self._reconnect_delay())

        if self.heartbeat_task:
            self.heartbeat_task.cancel()
        if self.balance_task:
            self.balance_task.cancel()
        if self.keepalive_task:
            self.keepalive_task.cancel()

    async def stop(self):
        self.running = False
        for task in (self.nav_task, self.heartbeat_task, self.balance_task, self.keepalive_task,
                     getattr(self, "_reroute_task", None),
                     getattr(self, "_cpu_task", None), getattr(self, "_pool_task", None)):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
        self.dqn.save(self._dqn_model_path())
        self._train_executor.shutdown(wait=False)
        self._pqc_executor.shutdown(wait=False)
        self._sign_executor.shutdown(wait=False)
        try:
            if getattr(self, "_pool", None) is not None:
                self._pool.shutdown()
        except Exception:
            pass
        try:
            getattr(self, "_pow_executor", None).shutdown(wait=False)
        except (AttributeError, TypeError):
            pass
        await self.disconnect()

def _normalize_node_input(raw):
    """Normalize a typed node answer for the startup prompt.

    Returns (kind, value): kind is "keep" (blank), "default" (d/D, use
    the seed node 62.83.173.198), "registry" (r/R, pick the best
    online node from the registry), "auto" (clear the
    saved node, back to the node_list.py fallback), "url" (value is the
    ws/wss URL to save), or "invalid" (value is a plain error message).
    Accepts a bare IP/host (ws://<host>:8080/ws), host:port
    (ws://<host>:<port>/ws), or a full ws:// / wss:// URL (a missing
    path becomes /ws)."""
    s = (raw or "").strip()
    if not s:
        return "keep", None
    if s.lower() == "d":
        return "default", FALLBACK_NODE
    if s.lower() == "r":
        return "registry", None
    if s.lower() == "auto":
        return "auto", None
    if any(ch.isspace() for ch in s):
        return "invalid", "no spaces allowed"
    if "://" in s:
        scheme, rest = s.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("ws", "wss"):
            return "invalid", "only ws:// or wss:// URLs, or a bare IP/host"
        if not rest or "@" in rest or "?" in rest or "#" in rest:
            return "invalid", "that does not look like a node URL"
        authority, _, path = rest.partition("/")
        host, port, err = _split_host_port(authority, required_port=False)
        if err:
            return "invalid", err
        if scheme == "wss" and port is None:
            authority_out = _fmt_host(host)
        else:
            authority_out = "%s:%d" % (_fmt_host(host), port or WS_DEFAULT_PORT)
        path = "/" + path if path else WS_PATH
        return "url", "%s://%s%s" % (scheme, authority_out, path)
    if "/" in s:
        return "invalid", "for a tunnel link paste the full wss:// URL"
    host, port, err = _split_host_port(s, required_port=False)
    if err:
        return "invalid", err
    return "url", "ws://%s:%d%s" % (_fmt_host(host), port or WS_DEFAULT_PORT, WS_PATH)


def _fmt_host(host):
    return "[%s]" % host if ":" in host else host


def _split_host_port(authority, required_port=False):
    """Split host[:port] (IPv6 in [brackets]). Returns (host, port, err)."""
    authority = authority.strip()
    if not authority:
        return None, None, "missing host/IP"
    host, port = authority, None
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None, None, "missing ] after IPv6 address"
        host = authority[1:end]
        tail = authority[end + 1:]
        if tail:
            if not tail.startswith(":") or not tail[1:].isdigit():
                return None, None, "port must be a number"
            port = int(tail[1:])
        if not re.fullmatch(r"[0-9a-fA-F:]+", host) or ":" not in host:
            return None, None, "that IPv6 address does not look right"
    elif authority.count(":") == 1:
        host, _, port_s = authority.partition(":")
        if not port_s.isdigit():
            return None, None, "port must be a number"
        port = int(port_s)
    elif authority.count(":") > 1:
        return None, None, "put IPv6 addresses in [brackets]"
    if port is not None and not (1 <= port <= 65535):
        return None, None, "port must be between 1 and 65535"
    if not host:
        return None, None, "missing host/IP"
    if ":" not in host:
        if re.fullmatch(r"[0-9.]+", host):
            parts = host.split(".")
            if len(parts) != 4 or any(not p.isdigit() or int(p) > 255 for p in parts):
                return None, None, "that IP address does not look right"
        elif not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
                              r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*", host):
            return None, None, "that host name does not look right"
    return host, port, None


def _save_node_url(settings, url, mode=None):
    """Persist node_url exactly like the --node flag path does."""
    settings["node_url"] = url
    if mode:
        settings["node_mode"] = mode
    if not isinstance(settings.get("privkey"), dict):
        settings.pop("privkey", None)
    save_settings(settings)


def _registry_int(node, keys):
    for k in keys:
        v = node.get(k)
        if isinstance(v, bool):
            continue
        try:
            return int(v)
        except (TypeError, ValueError):
            continue
    return None


def _parse_registry_nodes(payload):
    """Online-node entries from a registry /nodes payload, best first.

    Accepts {"nodes": [...]} or a bare list. Each entry needs a ws://
    (port-forwarded IP/host) or wss:// (tunnel) URL in ws_url/url/
    tunnel_url, or a bare ip/host. Ranking: highest height, then most
    miners, then registry-probed, then most peers. Offline entries and
    anything that is not a valid node URL are dropped."""
    nodes = payload.get("nodes") if isinstance(payload, dict) else payload
    if not isinstance(nodes, list):
        return []
    by_url = {}
    for n in nodes:
        if not isinstance(n, dict):
            continue
        online = n.get("online")
        if online is None:
            status = str(n.get("status") or "").strip().lower()
            online = status in ("online", "up", "ok") if status else True
        if online is not True or n.get("miner_ready") is False:
            continue
        raw = ""
        for k in ("ws_url", "tunnel_url", "wss_url", "miner_url", "url"):
            if n.get(k):
                raw = str(n[k]).strip()
                break
        if not raw:
            host = str(n.get("ip") or n.get("host") or "").strip()
            if not host:
                continue
            port = _registry_int(n, ("ws_port", "port"))
            raw = host if not port else "%s:%d" % (host, port)
        kind, url = _normalize_node_input(raw)
        if kind != "url":
            continue
        entry = {
            "url": url,
            "height": _registry_int(n, ("height", "chain_height",
                                        "block_height", "tip_height")),
            "miners": _registry_int(n, ("miners", "miners_active",
                                        "active_miners", "miner_count")),
            "peers": _registry_int(n, ("peers", "peer_count",
                                       "peers_active")),
            "probed": n.get("probed") is True,
            "miner_ready": n.get("miner_ready") is True,
            "score": _registry_int(n, ("score",)),
            "full": n.get("full") is True,
            "ping_ms": _registry_int(n, ("ping_ms",)),
            "host": str(n.get("ip") or n.get("host") or "").strip().lower(),
        }
        _miners = entry["miners"] if entry["miners"] is not None else 0
        entry["full"] = entry["full"] or _miners >= NODE_MINER_CAP
        key = (0 if entry["full"] else 1,
               entry["score"] if entry["score"] is not None else -1,
               entry["height"] if entry["height"] is not None else -1,
               -(entry["miners"] if entry["miners"] is not None else 0),
               1 if entry["probed"] else 0,
               entry["peers"] if entry["peers"] is not None else -1)
        entry["rank"] = key
        old = by_url.get(url)
        if old is None or key > old["rank"]:
            by_url[url] = entry
    return sorted(by_url.values(),
                  key=lambda e: (e["rank"], e["url"]), reverse=True)


def _fetch_registry_payload(url=REGISTRY_URL,
                            timeout=REGISTRY_FETCH_TIMEOUT, attempts=None):
    """GET registry /nodes JSON with retries. https only (http loopback
    test registry); response capped at 1 MB. Uses system proxy settings
    when present instead of bypassing them."""
    from urllib.parse import urlparse
    import time as _time
    import urllib.request
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if not (u.scheme == "https" and host) and not (
            u.scheme == "http" and host in ("localhost", "127.0.0.1", "::1")):
        raise ValueError("registry URL must be https://")
    last_error = None
    _attempts = REGISTRY_FETCH_ATTEMPTS if attempts is None else max(1, int(attempts))
    for attempt in range(_attempts):
        try:
            req = urllib.request.Request(
                url, headers={"Accept": "application/json",
                              "User-Agent": "Munex-PC-Miner"})
            opener = urllib.request.build_opener()
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise OSError("registry HTTP %s" % status)
                body = resp.read(1_000_001)
            if len(body) > 1_000_000:
                raise ValueError("registry response too large")
            return json.loads(body.decode("utf-8"))
        except Exception as e:
            last_error = e
            if attempt + 1 < _attempts:
                _time.sleep(0.75 * (attempt + 1))
    raise last_error

def _probe_node_url(url, timeout=REGISTRY_PROBE_TIMEOUT):
    """Ping ms if a TCP (ws://) or TLS (wss:// tunnel) connection to
    the node opens, else None. No WebSocket handshake/registration."""
    from urllib.parse import urlparse
    writer = None
    import time as _time
    started = _time.monotonic()
    try:
        u = urlparse(url)
        host = u.hostname
        if not host:
            return None
        port = u.port or (443 if u.scheme == "wss" else WS_DEFAULT_PORT)
        writer = socket.create_connection((host, port), timeout=timeout)
        writer.settimeout(timeout)
        if u.scheme == "wss":
            import ssl
            writer = ssl.create_default_context().wrap_socket(
                writer, server_hostname=host)
        return max(0, int((_time.monotonic() - started) * 1000))
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


def _choose_registry_node(fetch=None, probe=None):
    """Best reachable online registry node, or the seed fallback.

    Returns (url, detail). Candidates are probed concurrently and the
    highest-ranked one that answers wins, so a dead top entry does not
    get saved. Any registry failure (down, bad JSON, no online node,
    none reachable) falls back to the seed node; this never raises."""
    fetch = fetch or _fetch_registry_payload
    probe = probe or _probe_node_url
    try:
        entries = _parse_registry_nodes(fetch())
    except Exception as e:
        return FALLBACK_NODE, "registry unreachable (%s: %s)" % (
            type(e).__name__, e)
    if not entries:
        return FALLBACK_NODE, "registry listed no online node"
    head = entries[:REGISTRY_PROBE_LIMIT]
    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=len(head)) as pool:
            reachable = list(pool.map(lambda e: probe(e["url"]), head))
    except Exception:
        reachable = [probe(e["url"]) for e in head]
    live = []
    for entry, ping in zip(head, reachable):
        if ping is True:
            ping = entry.get("ping_ms") if entry.get("ping_ms") is not None else 9999
        if ping is not None and ping is not False:
            live.append((entry, int(ping)))
    if live:
        max_height = max((e["height"] or 0) for e, _ in live)
        synced = [(e, ping) for e, ping in live if (e["height"] or 0) >= max_height - REROUTE_TIP_WINDOW] or live  # heartbeat stats lag ~5min
        not_full = [(e, ping) for e, ping in synced if not e.get("full")]
        if not_full:
            entry, ping = min(not_full, key=lambda x: (x[1], x[0]["miners"] or 0, -(x[0]["score"] or 0)))
        else:
            # Every reachable node is full: least-loaded wins, never stall.
            entry, ping = min(synced, key=lambda x: (x[0]["miners"] or 0, x[1], -(x[0]["score"] or 0)))
        bits = []
        if entry["height"] is not None:
            bits.append("height %d" % entry["height"])
        if entry["miners"] is not None:
            bits.append("%d miners" % entry["miners"])
        bits.append("ping %dms" % ping)
        if entry["probed"]:
            bits.append("probed")
        return entry["url"], ", ".join(bits) or "online"
    return FALLBACK_NODE, "no registry node answered a probe"


def _entry_for_url(entries, url):
    """Registry entry for the node we are connected to, or None.

    Matches the normalized ws URL, or the bare host (a tunnel URL for
    the same node will not match either; unknown current node means
    no voluntary move, only the on-drop pick below)."""
    if not url:
        return None
    kind, norm = _normalize_node_input(str(url))
    if kind != "url":
        return None
    for e in entries:
        if e.get("url") == norm:
            return e
    from urllib.parse import urlparse
    host = (urlparse(norm).hostname or "").lower()
    if host:
        for e in entries:
            if e.get("host") and e["host"] == host:
                return e
    return None


def _reroute_candidates(entries, current):
    """Non-full, roomy, near-tip entries other than current, best first."""
    heights = [e["height"] for e in entries if e.get("height") is not None]
    tip = max(heights) if heights else None
    out = []
    for e in entries:
        if current is not None and e.get("url") == current.get("url"):
            continue
        miners = e.get("miners")
        if e.get("full") or miners is None or miners > REROUTE_TARGET_MAX_MINERS:
            continue
        if tip is not None and e.get("height") is not None \
                and e["height"] < tip - REROUTE_TIP_WINDOW:
            continue
        out.append(e)
    out.sort(key=lambda e: (e["miners"], e.get("ping_ms") or 9999,
                            -(e.get("score") or 0), e["url"]))
    return out


def _reroute_target(entries, current_url):
    """(target_entry, reason) for a voluntary mid-session move.

    Target is None unless the current node is at/over cap and a roomy
    near-tip alternative exists. All-full / no-room / unknown current
    all stay put: connected miners are never kicked into a stall."""
    cur = _entry_for_url(entries, current_url)
    if cur is None:
        return None, "current node not in registry"
    miners = cur.get("miners")
    if not cur.get("full") and (miners is None or miners < NODE_MINER_CAP):
        return None, "current node %s miners, under cap %d" % (
            miners, NODE_MINER_CAP)
    cands = _reroute_candidates(entries, cur)
    if not cands:
        return None, "current node full (%s miners) but no roomy node" % miners
    return cands[0], "current node full (%s miners)" % miners


def _drop_reroute_target(entries, current_url):
    """(target_entry, reason) after a disconnect/degrade.

    Stay on the current node if it is still listed non-full and near
    the tip (no flapping to a marginally emptier node). Otherwise pick
    the roomiest non-full near-tip node; if every node is full pick
    the least-loaded one only when it is emptier than current, else
    stay. Never returns the current node itself."""
    cur = _entry_for_url(entries, current_url)
    heights = [e["height"] for e in entries if e.get("height") is not None]
    tip = max(heights) if heights else None
    if cur is not None and not cur.get("full") \
            and (cur.get("miners") is None or cur["miners"] < NODE_MINER_CAP) \
            and (tip is None or cur.get("height") is None
                 or cur["height"] >= tip - REROUTE_TIP_WINDOW):
        return None, "current node still non-full, staying"
    cands = _reroute_candidates(entries, cur)
    if cands:
        return cands[0], "current node full/gone, roomy node available"
    others = [e for e in entries
              if cur is None or e.get("url") != cur.get("url")]
    if not others:
        return None, "no other node"
    least = min(others, key=lambda e: (e.get("miners") if e.get("miners") is not None else 9999,
                                       e.get("ping_ms") or 9999, e["url"]))
    if cur is not None and cur.get("miners") is not None \
            and (least.get("miners") is None or least["miners"] >= cur["miners"]):
        return None, "all nodes full, current is least-loaded"
    return least, "all nodes full, least-loaded other node"


def _node_mode(settings):
    """pinned (explicit d/typed/--node: never reroute), registry
    (typed r), or auto (no explicit choice). Settings written before
    node_mode existed: a saved node_url counts as pinned, none as
    auto, so nobody is moved off a node they chose by hand."""
    mode = str((settings or {}).get("node_mode") or "").strip().lower()
    if mode in ("pinned", "registry", "auto"):
        return mode
    return "pinned" if str((settings or {}).get("node_url") or "").strip() else "auto"


def _prompt_node_url(settings):
    """Ask which node to use, interactive terminals only.

    Blank keeps the current saved node (or the node_list.py fallback
    when none is saved). A typed IP/host/URL is saved as node_url.
    Typing "d" uses the default seed node 62.83.173.198. Typing "r"
    picks the best online node from the registry (seed fallback) and
    saves it. Typing "auto" clears the saved node and returns to the
    node_list.py fallback (seed node by default).
    Non-TTY stdin (pipes, automation) never prompts and never stalls.
    Returns the chosen kind ("keep"/"default"/"registry"/"auto"/"url")
    or None when no prompt ran."""
    try:
        if not sys.stdin.isatty():
            return None
    except Exception:
        return None
    current = (settings.get("node_url") or "").strip()
    shown = current if current else "auto (node_list.py fallback, seed 62.83.173.198 first)"
    print(f"\n{_c(CYN, 'Which node should this miner use?')}{RST}")
    print(f"  Current: {_c(CYN, shown)}{RST}")
    print("  Press Enter to keep it, type a node IP/host/URL to change it")
    print("  (example: 216.82.17.91  or  ws://216.82.17.91:8080/ws  or a wss:// tunnel link),")
    print("  [input d = default seed node 62.83.173.198]")
    print("  [input r = registry: best online node, seed fallback]")
    print("  or type auto to clear the saved node and use the registry best (seed fallback).")
    print("  d / a typed node pins that node; r / auto reroute to a less-loaded node if yours fills up.")
    while True:
        try:
            ans = input(f"{_c(CYN, 'Node IP/host/URL [d = default seed 62.83.173.198, r = registry, Enter = keep current]: ')}{RST}")
        except (EOFError, KeyboardInterrupt):
            print(f"  Keeping current node: {_c(CYN, shown)}{RST}")
            return "keep"
        kind, value = _normalize_node_input(ans)
        if kind == "keep":
            print(f"  Keeping current node: {_c(CYN, shown)}{RST}")
            return "keep"
        if kind == "default":
            _save_node_url(settings, value, mode="pinned")
            print(f"  Using default seed node: {_c(CYN, value)}{RST} (saved for next time)")
            return "default"
        if kind == "registry":
            print("  Asking the registry for the best online node...")
            url, detail = _choose_registry_node()
            _save_node_url(settings, url, mode="registry")
            if url == FALLBACK_NODE and detail.startswith(("registry", "no registry")):
                print(f"  {_c(YLW, detail + ' - using default seed node:')}{RST} {_c(CYN, url)}{RST} (saved for next time)")
            else:
                print(f"  Using registry node: {_c(CYN, url)}{RST} ({detail}; saved for next time)")
            return "registry"
        if kind == "auto":
            _save_node_url(settings, "", mode="auto")
            print(f"  Saved node cleared. Using {_c(CYN, 'auto (registry best, seed fallback)')}{RST}")
            return "auto"
        if kind == "url":
            _save_node_url(settings, value, mode="pinned")
            print(f"  Using node: {_c(CYN, value)}{RST} (saved for next time)")
            return "url"
        print(f"{_c(RED, '  Not a valid node: ' + value + '.')}{RST} "
              f"Try an IP like 216.82.17.91, a ws:// or wss:// URL, d for default seed 62.83.173.198, r for the registry, auto, or Enter to keep current.")

async def main():
    parser = argparse.ArgumentParser(description="PC Miner — Official MCX PoG Miner")
    parser.add_argument("--node", help="WebSocket URL (pins one node and skips the node prompt; saved as node_url)")
    parser.add_argument("--wallet", help="Wallet address")
    parser.add_argument("--privkey", help="Private key hex")
    parser.add_argument("--miner-id", help="Custom base miner ID")
    parser.add_argument("--cpu", type=int, default=None,
                        help="Target CPU usage out of 100%% (1-100; overrides prompt/settings)")
    parser.add_argument("--procs", type=int, default=None,
                        help="Worker processes for PoW/deep planning (default: auto = cores-1; 0 = threads only)")
    parser.add_argument("--max-maze-size", type=int, default=0,
                        help="R63: cap this miner's maze size. At/above the cap the miner will not catch (no growth) and keeps mining its current maze. 0 = no cap. Local choice, NOT a chain rule.")
    parser.add_argument("--no-local-gen", action="store_true",
                        help="R63: disable local maze generation (use the node-sent maze only).")
    args = parser.parse_args()

    settings = load_settings()
    first_run = not settings.get("wallet")

    # CPU-TARGET-1: resolve target precedence CLI > prompt > settings > 50.
    # The prompt shows the stored value; Enter keeps it; non-interactive
    # (EOF) keeps it silently.
    _cpu_default = _clamp_cpu_percent(settings.get("cpu_percent", 50))
    if args.cpu is not None:
        cpu_percent = _clamp_cpu_percent(args.cpu, _cpu_default)
        settings["cpu_percent"] = cpu_percent
        save_settings(settings)
    else:
        try:
            _ans = input(f"{_c(CYN, 'Target CPU usage out of 100%')} [{_cpu_default}]: {RST}").strip()
        except (EOFError, KeyboardInterrupt):
            _ans = ""
        cpu_percent = _clamp_cpu_percent(_ans, _cpu_default) if _ans else _cpu_default
        if cpu_percent != settings.get("cpu_percent"):
            settings["cpu_percent"] = cpu_percent
            save_settings(settings)
    print(f"CPU target: {_c(CYN, str(cpu_percent) + '%')} of {os.cpu_count() or '?'} cores")

    if first_run:
        print(f"\n{_c(CYN, '╔══════════════════════════════════════╗')}{RST}")
        print(f"{_c(CYN, '║      PC Miner — First Time Setup     ║')}{RST}")
        print(f"{_c(CYN, '╚══════════════════════════════════════╝')}{RST}\n")

    if not args.wallet or not args.privkey:
        w, pk, existing_keys = load_wallet()
        if w and pk:
            args.wallet, args.privkey = w, pk
            try:
                pub_hex = _pubkey_from_privkey(pk)
                derived_addr = pubkey_to_address(pub_hex)
                if derived_addr.lower() != w.lower():
                    log(f"{_c(RED, 'Wallet address mismatch!')} Stored: {_c(CYN, w)}  Derived: {_c(CYN, derived_addr)}", "error", "sys0")
                    log(f"{_c(YLW, 'Fixing stored wallet to match private key...')}", "warning", "sys0")
                    args.wallet = derived_addr
                    settings["wallet"] = derived_addr
                    if settings.get("_encrypted") and not isinstance(settings.get("privkey"), dict):
                        settings.pop("privkey", None)
                    save_settings(settings)
            except Exception:
                pass
            if not first_run:
                log(f"Loaded wallet: {_c(CYN, args.wallet)}", "info", "sys0")
        else:
            try:
                _have = input(f"{_c(CYN, 'Do you have a wallet already? (y/N): ')}{RST}").strip().lower()
            except (EOFError, KeyboardInterrupt):
                _have = ""
            if _have in ("y", "yes"):
                while True:
                    try:
                        _pk = input(f"{_c(CYN, 'Private key hex: ')}{RST}").strip()
                        _addr = input(f"{_c(CYN, 'Wallet address: ')}{RST}").strip()
                    except (EOFError, KeyboardInterrupt):
                        print(f"{_c(RED, 'Import cancelled \u2014 no wallet saved.')}{RST}")
                        raise SystemExit(1)
                    if _pk.startswith(("0x", "0X")):
                        _pk = _pk[2:]
                    if not re.fullmatch(r"[0-9a-fA-F]{64}", _pk):
                        print(f"{_c(RED, 'Not a valid 32-byte hex private key.')}{RST}")
                        continue
                    if not re.fullmatch(r"0[xX][0-9a-fA-F]{40}", _addr):
                        print(f"{_c(RED, 'Not a valid wallet address (0x + 40 hex chars).')}{RST}")
                        continue
                    try:
                        _derived = pubkey_to_address(_pubkey_from_privkey(_pk))
                    except Exception:
                        print(f"{_c(RED, 'Could not derive an address from that private key.')}{RST}")
                        continue
                    if _derived.lower() != _addr.lower():
                        print(f"{_c(RED, 'Wallet address does not match the private key!')} Typed: {_c(CYN, _addr)}  Derived: {_c(CYN, _derived)}")
                        continue
                    break
                args.wallet, args.privkey = _derived, _pk
                settings["wallet"] = _derived
                settings["privkey"] = _pk
                passphrase = _get_passphrase(confirm=True)
                if passphrase:
                    settings = _encrypt_settings_keys(settings, passphrase)
                save_settings(settings)
                print(f"{_c(GRN, 'Imported wallet:')} {_c(CYN, args.wallet)}")
            else:
                w, pk, _, pqc_pub_hex, pqc_priv_hex = generate_keypair()
                args.wallet, args.privkey = w, pk
                settings["wallet"] = w
                settings["privkey"] = pk
                if pqc_pub_hex and pqc_priv_hex:
                    settings["pqc_pub"] = pqc_pub_hex
                    settings["pqc_priv"] = pqc_priv_hex
                    pqc_pub = bytes.fromhex(pqc_pub_hex)
                    pqc_priv = bytes.fromhex(pqc_priv_hex)
                passphrase = _get_passphrase(confirm=True)
                if passphrase:
                    settings = _encrypt_settings_keys(settings, passphrase)
                save_settings(settings)
                print(f"{_c(GRN, 'Generated new wallet:')} {_c(CYN, args.wallet)}")
                print(f"{_c(YLW, 'Private key:')} {args.privkey}")
                print(f"{_c(RED, 'SAVE YOUR PRIVATE KEY!')}\n")

    if args.wallet and args.wallet != settings.get("wallet"):
        settings["wallet"] = args.wallet
    _existing_pk = settings.get("privkey")
    # Never clobber an encrypted privkey with a plaintext one. If the on-disk
    # value is a dict (encrypted), leave it alone — the user must decrypt it
    # via passphrase first, not pass --privkey on the command line.
    if args.privkey and not isinstance(_existing_pk, dict) and args.privkey != _existing_pk:
        settings["privkey"] = args.privkey

    _, _, maze_keys, pqc_pub, pqc_priv = load_wallet_full()
    # R24: the node now derives the expected miner_id from
    # block_signing_pub (the maze key) instead of the identity
    # pub_key, while still verifying the register signature
    # against the identity pub_key. Honour a stored maze key:
    # the first stored key owns this miner's maze (and, via
    # PCMiner.__init__, its stable miner_id), so a second miner
    # on a shared wallet mines under its own distinct maze key
    # instead of the identity key - the R14-remap seal bug
    # (producer_pub != attestation pubkey) is gone. With no
    # stored maze key, fall back to the identity keypair as
    # before (the first miner on a wallet).
    if maze_keys:
        log(f"{_c(YLW, 'Stored maze key(s) found:')} using the first stored maze key "
            f"for maze/block operations (distinct maze key per miner on a shared wallet). "
            f"Maze progress stays under {_c(CYN, args.wallet)}.", "warning", "sys0")
        mp, mz = maze_keys[0]["priv"], maze_keys[0]["pub"]
    else:
        mp = args.privkey
        mz = _pubkey_from_privkey(args.privkey)
    if not pqc_pub or not pqc_priv:
        if PQC_AVAILABLE:
            pqc_pub, pqc_priv = pqc_keygen()
            settings["pqc_pub"] = pqc_pub.hex()
            settings["pqc_priv"] = pqc_priv.hex()
            settings["maze_keys"] = maze_keys
            if not isinstance(settings.get("privkey"), dict):
                settings.pop("privkey", None)
            save_settings(settings)
            log(f"{_c(GRN, 'Generated ML-DSA-65 PQC keys')} ({len(pqc_pub)} bytes)", "info", "sys0")
        else:
            pqc_pub, pqc_priv = b"", b""

    # mp/mz are already chosen above (first stored maze key, else
    # the identity keypair). Do NOT call choose_maze_key here - it
    # prompts, which would stall a headless start.

    model_format = settings.get("model_format", "json")
    core_suffix = settings.get("core_suffix", "genius")

    _prompt_kind = None
    if args.node:
        # Explicit --node pins that node: never rerouted away.
        _save_node_url(settings, args.node, mode="pinned")
    else:
        # No --node flag: ask which node to use (interactive only;
        # blank keeps saved/auto, auto clears the saved node).
        _prompt_kind = _prompt_node_url(settings)

    _mode = "pinned" if args.node else _node_mode(settings)
    _session_node = args.node or settings.get("node_url") or None
    if _mode in ("auto", "registry") and _prompt_kind != "registry":
        # REROUTE-1 initial selection: no explicit node choice (auto)
        # or a saved registry choice starts on the registry best
        # (non-full near tip, else least-loaded, seed fallback) --
        # not blindly on a possibly-full seed. Bounded fetch.
        print("  Asking the registry for the best online node...")
        _url, _detail = _choose_registry_node(
            fetch=lambda: _fetch_registry_payload(
                timeout=REROUTE_FETCH_TIMEOUT_S, attempts=1))
        print(f"  Using registry node: {_c(CYN, _url)}{RST} ({_detail})")
        _session_node = _url
        if _mode == "registry":
            _save_node_url(settings, _url, mode="registry")

    miner = PCMiner(args.wallet, args.privkey, miner_id=args.miner_id,
                    node_url=_session_node, node_mode=_mode,
                    core_suffix=core_suffix, mazepriv=mp, mazepub=mz,
                    pqc_pub=pqc_pub, pqc_priv=pqc_priv, model_format=model_format,
                    cpu_percent=cpu_percent, proc_workers=args.procs, max_maze_size=args.max_maze_size, local_gen=(not args.no_local_gen))
    miner._maze_keys = maze_keys
    print(BANNER)
    try:
        await miner.run()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await miner.stop()
        print(f"\n{_c(GRN, '[SHUTDOWN] Miner stopped gracefully')}{RST}")

if __name__ == "__main__":
    _mp.freeze_support()          # CPU-TARGET-3: needed for spawn-based workers in frozen (.exe) builds
    try:
        # Double-click / Windows Store Python can start in a protected
        # working directory. Miner data files belong beside the script.
        os.chdir(_SCRIPT_DIR)
    except OSError:
        pass
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{_c(GRN, '[SHUTDOWN] Miner stopped gracefully')}{RST}")
    except SystemExit as exc:
        if exc.code not in (None, 0):
            print(f"\n[FATAL] PC Miner exited with code {exc.code}. See messages above.", flush=True)
            _pause_before_close()
        raise
    except BaseException as exc:
        _report_fatal(exc, "miner startup/run")
        sys.exit(1)
    sys.exit(0)
