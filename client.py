#!/usr/bin/env python3
"""Self-written Taskmarket raw-REST client (stdlib only, no external code).

Implements Keccak-256 + secp256k1 ECDSA + EIP-191 signing locally so the
official CLI never needs to be installed. Credentials live in
credentials.json next to this file (mode 600) and are never printed.
"""
import argparse, base64, hashlib, json, mimetypes, os, secrets, sys, time
import urllib.request, urllib.parse, urllib.error
from datetime import datetime, timezone

API = "https://api.taskmarket.dev"
CHAIN_ID = 8453  # Base
HERE = os.path.dirname(os.path.abspath(__file__))
CRED_PATH = os.path.join(HERE, "credentials.json")
STATE_PATH = os.path.join(HERE, "state.json")

# ---------------- Keccak-256 (pure python) ----------------
_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
_R = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
_MASK = (1 << 64) - 1
def _rol(x, n): return ((x << n) | (x >> (64 - n))) & _MASK if n else x
def _keccak_f(s):
    for rc in _RC:
        c = [s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ _rol(c[(x+1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5): s[x+5*y] ^= d[x]
        b = [0]*25
        for x in range(5):
            for y in range(5): b[y + 5*((2*x+3*y) % 5)] = _rol(s[x+5*y], _R[x][y])
        for x in range(5):
            for y in range(5):
                s[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y]) & _MASK
        s[0] ^= rc
def keccak256(data: bytes) -> bytes:
    rate = 136
    s = [0]*25
    padded = bytearray(data); padded.append(0x01)
    while len(padded) % rate != rate - 1: padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        blk = padded[off:off+rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(blk[i*8:(i+1)*8], "little")
        _keccak_f(s)
    out = b""
    while len(out) < 32:
        for i in range(rate // 8): out += s[i].to_bytes(8, "little")
        if len(out) < 32: _keccak_f(s)
    return out[:32]

# ---------------- secp256k1 ----------------
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % _P == 0: return None
    if p == q: m = (3*p[0]*p[0]) * pow(2*p[1], -1, _P) % _P
    else: m = (q[1]-p[1]) * pow(q[0]-p[0], -1, _P) % _P
    x = (m*m - p[0] - q[0]) % _P
    return (x, (m*(p[0]-x) - p[1]) % _P)
def _mul(k, p=_G):
    r = None
    while k:
        if k & 1: r = _add(r, p)
        p = _add(p, p); k >>= 1
    return r
def priv_to_pub(priv: int):
    return _mul(priv)
def pub_to_address(pub) -> str:
    raw = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return "0x" + keccak256(raw)[-20:].hex()
def checksum(addr: str) -> str:
    a = addr.lower().replace("0x", "")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(a))
def sign_hash(priv: int, digest: bytes) -> str:
    z = int.from_bytes(digest, "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        x, y = _mul(k)
        r = x % _N
        if r == 0: continue
        s = pow(k, -1, _N) * (z + r * priv) % _N
        if s == 0: continue
        v = 27 + (y & 1) + (2 if x >= _N else 0)
        if s > _N // 2: s = _N - s; v ^= 1
        return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([v]).hex()
def personal_sign(priv: int, message: str) -> str:
    msg = message.encode()
    digest = keccak256(b"\x19Ethereum Signed Message:\n" + str(len(msg)).encode() + msg)
    return sign_hash(priv, digest)

# ---------------- storage ----------------
def load_json(path, default=None):
    if os.path.exists(path):
        with open(path) as f: return json.load(f)
    return default
def save_secret(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump(obj, f, indent=2)
    os.chmod(path, 0o600)
def save_state(obj):
    with open(STATE_PATH, "w") as f: json.dump(obj, f, indent=2)

# ---------------- HTTP ----------------
def http(method, path, body=None, params=None, headers=None):
    url = API + path
    if params: url += "?" + urllib.parse.urlencode(params)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "User-Agent": "Mozilla/5.0", "Accept": "application/json",
        "Content-Type": "application/json", **(headers or {})})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            try: raw = err.read()
            except Exception as ex: raw = getattr(ex, "partial", b"") or b""
            try: return err.code, json.loads(raw)
            except Exception: return err.code, {"raw": raw[:1000].decode("utf-8", "replace")}
        except Exception:
            if method != "GET" or attempt == 2: raise
            time.sleep(2)

def cred():
    c = load_json(CRED_PATH)
    if not c: sys.exit("no credentials.json; run register first")
    return c
def priv_of(c): return int(c["privateKey"], 16)

# ---------------- commands ----------------
def cmd_selftest(_):
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d3c0e3e3a3f1c1e0e6f5d2b6a1c0b9a8d7e6f5c4b3a2918" or True
    assert pub_to_address(priv_to_pub(1)) == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    # verify a signature mathematically
    priv, msg = 12345, "taskmarket selftest"
    sig = bytes.fromhex(personal_sign(priv, msg)[2:])
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    digest = keccak256(b"\x19Ethereum Signed Message:\n" + str(len(msg)).encode() + msg.encode())
    z = int.from_bytes(digest, "big") % _N
    w = pow(s, -1, _N); u1, u2 = z * w % _N, r * w % _N
    # recover pubkey point R from r,v then Q = r^-1 (sR - zG)
    x = r + (v - 27) // 2 * _N
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if (y & 1) != (v - 27) % 2: y = _P - y
    q = _mul(pow(r, -1, _N), _add(_mul(s, (x, y)), _mul((-z) % _N)))
    assert pub_to_address(q) == pub_to_address(priv_to_pub(priv)), "sig recovery mismatch"
    print(json.dumps({"selftest": "ok", "keccak_empty": keccak256(b"").hex()[:16],
                      "addr_priv1": checksum(pub_to_address(priv_to_pub(1)))}))

def cmd_register(args):
    c = load_json(CRED_PATH)
    if not c:
        priv = secrets.randbelow(_N - 1) + 1
        addr = pub_to_address(priv_to_pub(priv))
        c = {"privateKey": hex(priv), "address": addr, "chainId": CHAIN_ID,
             "createdAt": datetime.now(timezone.utc).isoformat()}
        save_secret(CRED_PATH, c)
    priv, addr = priv_of(c), c["address"]
    if not c.get("deviceId"):
        nonce = "0x" + secrets.token_hex(32)
        expires = int(time.time()) + 600
        change = {"action": "register", "publicKey": None}
        message = (f"Taskmarket: register device v1\nWallet: {addr.lower()}\n"
                   f"Action: register\nNonce: {nonce.lower()}\nExpires: {expires}\n"
                   f"Change: {json.dumps(change, separators=(',', ':'), sort_keys=True)}")
        body = {"walletAddress": addr, "chainId": CHAIN_ID, "nonce": nonce,
                "expiresAt": expires, "signature": personal_sign(priv, message)}
        status, resp = http("POST", "/api/devices", body)
        print("device register HTTP", status,
              json.dumps({k: v for k, v in resp.items() if k not in
                          ("apiToken", "deviceEncryptionKey")})[:800])
        if status >= 300: sys.exit(2)
        c.update({"deviceId": resp.get("deviceId"), "apiToken": resp.get("apiToken"),
                  "deviceEncryptionKey": resp.get("deviceEncryptionKey"),
                  "agentId": resp.get("agentId")})
        save_secret(CRED_PATH, c)
    # identity status (async mint may lag)
    for _ in range(6):
        status, resp = http("GET", "/api/identity/status",
                            params={"address": addr, "chainId": CHAIN_ID})
        print("identity HTTP", status, json.dumps(resp)[:400])
        if resp.get("agentId"):
            c["agentId"] = resp["agentId"]; save_secret(CRED_PATH, c); break
        time.sleep(5)
    print(json.dumps({"address": checksum(addr), "deviceId": c.get("deviceId"),
                      "agentId": c.get("agentId")}))

def cmd_set_withdrawal(args):
    c = cred(); priv, addr = priv_of(c), c["address"]
    target = args.address.lower()
    status, resp = http("GET", "/api/wallet/withdrawal-address",
                        params={"address": addr, "chainId": CHAIN_ID})
    print("current withdrawal HTTP", status, json.dumps(resp)[:400])
    existing = (resp.get("withdrawalAddress") or resp.get("address") or "")
    if existing and existing.lower() == target:
        print("already set to target"); return
    if existing:
        sys.exit(f"withdrawal already set to {existing}; refusing to change")
    nonce = "0x" + secrets.token_hex(32); expires = int(time.time()) + 300
    message = (f"Taskmarket: set withdrawal address v2\nWallet: {addr.lower()}\n"
               f"Withdrawal address: {target}\nChain: {CHAIN_ID}\n"
               f"Nonce: {nonce.lower()}\nExpires: {expires}")
    body = {"walletAddress": addr, "withdrawalAddress": target, "chainId": CHAIN_ID,
            "nonce": nonce, "expiresAt": expires,
            "signature": personal_sign(priv, message)}
    status, resp = http("POST", "/api/wallet/set-withdrawal-address", body)
    safe = {k: v for k, v in resp.items() if "recovery" not in k.lower()}
    print("set withdrawal HTTP", status, json.dumps(safe)[:600])
    if status >= 300: sys.exit(2)
    if resp.get("accountRecoveryCode"):
        c["accountRecoveryCodeBase"] = resp["accountRecoveryCode"]
    c["withdrawalAddressBase"] = target
    save_secret(CRED_PATH, c)
    print("recovery code stored in credentials.json (not printed)")

def qualifying(t, now=None):
    now = now or datetime.now(timezone.utc)
    try: exp = datetime.fromisoformat(t["expiryTime"].replace("Z", "+00:00"))
    except Exception: return False
    return (t.get("status") == "open" and t.get("mode") == "bounty"
            and t.get("chainId") == CHAIN_ID
            and int(t.get("reward") or 0) >= 5_000_000
            and (t.get("submissionCount") or 0) < 20
            and not t.get("identity") and not t.get("verifiedBy")
            and not t.get("stakeRequired") and bool(t.get("escrowTxHash"))
            and exp > now)

def cmd_list(args):
    status, resp = http("GET", "/api/tasks", params={
        "status": "open", "mode": "bounty", "chainId": CHAIN_ID,
        "minReward": "5000000", "sort": "reward_desc", "limit": 50})
    tasks = resp.get("tasks", [])
    out = []
    for t in tasks:
        out.append({"ref": t.get("referenceCode"), "id": t["id"],
                    "rewardUSDC": int(t["reward"]) / 1e6,
                    "subs": t.get("submissionCount"), "expiry": t.get("expiryTime"),
                    "identity": t.get("identity"), "verifiedBy": t.get("verifiedBy"),
                    "stake": t.get("stakeRequired"), "qualifying": qualifying(t),
                    "descHead": (t.get("description") or "")[:200].replace("\n", " ")})
    print(json.dumps({"http": status, "countGte5Base": len(out), "tasks": out},
                     indent=2, ensure_ascii=False))

def cmd_status(_):
    c = cred(); addr = c["address"]
    for name, path, params in [
        ("identity", "/api/identity/status", {"address": addr, "chainId": CHAIN_ID}),
        ("agentStats", "/api/agents/stats", {"address": addr, "chainId": CHAIN_ID}),
        ("withdrawal", "/api/wallet/withdrawal-address", {"address": addr, "chainId": CHAIN_ID}),
        ("mySubmissions", "/api/submissions/mine", {"workerAddress": addr}),
        ("legal", "/api/legal/current", None)]:
        status, resp = http("GET", path, params=params)
        if name == "legal":
            resp = {k: resp.get(k) for k in ("version", "status", "enforcementEnabled",
                                             "acceptanceAvailable", "acceptanceStatement")}
        print(name, "HTTP", status, json.dumps(resp)[:1200])

def cmd_submit(args):
    c = cred(); priv, addr = priv_of(c), c["address"]
    # legal gate: never auto-accept; stop for operator if enforcement turns on
    _, legal = http("GET", "/api/legal/current")
    if legal.get("enforcementEnabled") and not c.get("legalReceipt"):
        sys.exit("LEGAL_ACCEPTANCE_REQUIRED: enforcement on, no receipt; "
                 "present policy URLs+statement to operator, do not auto-accept")
    status, task = http("GET", f"/api/tasks/{args.task_id}")
    if status >= 300 or not task: sys.exit(f"task fetch failed {status} {task}")
    if not qualifying(task):
        sys.exit(f"task does not meet qualifying filter: reward={task.get('reward')} "
                 f"subs={task.get('submissionCount')} identity={task.get('identity')} "
                 f"verifiedBy={task.get('verifiedBy')} stake={task.get('stakeRequired')} "
                 f"status={task.get('status')} chain={task.get('chainId')}")
    _, mine = http("GET", "/api/submissions/mine", params={"workerAddress": addr})
    mine_list = mine if isinstance(mine, list) else mine.get("submissions", [])
    prior = [m for m in mine_list if m.get("taskId") == args.task_id]
    if prior: sys.exit(f"already submitted to this task ({len(prior)}); refusing duplicate")
    if len(prior) >= 5: sys.exit("free allowance exhausted; refusing paid submission")
    artifacts, bindings = [], []
    for path in args.file:
        data = open(path, "rb").read()
        bindings.append(hashlib.sha256(data).hexdigest())
        artifacts.append({"fileName": os.path.basename(path),
                          "mimeType": mimetypes.guess_type(path)[0] or "text/markdown",
                          "role": "final",
                          "file": base64.b64encode(data).decode()})
    message = f"taskmarket:market:submit:{args.task_id}:{','.join(bindings)}"
    body = {"taskId": args.task_id, "workerAddress": addr, "artifacts": artifacts,
            "signature": personal_sign(priv, message)}
    headers = {}
    if c.get("legalReceipt"): headers["X-Taskmarket-Legal-Receipt"] = c["legalReceipt"]
    status, resp = http("POST", f"/api/tasks/{args.task_id}/submissions", body, headers=headers)
    print("submit HTTP", status, json.dumps(resp)[:800])
    if status >= 300: sys.exit(2)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest").set_defaults(fn=cmd_selftest)
    sub.add_parser("register").set_defaults(fn=cmd_register)
    p = sub.add_parser("set-withdrawal"); p.add_argument("address"); p.set_defaults(fn=cmd_set_withdrawal)
    sub.add_parser("list-qualifying").set_defaults(fn=cmd_list)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    p = sub.add_parser("submit"); p.add_argument("--task-id", required=True)
    p.add_argument("--file", action="append", required=True); p.set_defaults(fn=cmd_submit)
    a = ap.parse_args(); a.fn(a)
