# app.py: Device Gateway (owner panel, live SMS, send SMS), Postgres/Supabase storage
#
# Render Start Command:
#   gunicorn --workers 1 --threads 8 app:app
#
# Render Environment variables:
#   DATABASE_URL    = postgresql://postgres.<ref>:<password>@<pooler-host>:5432/postgres
#   OWNER_PASSWORD  = your-owner-password

import json
import os
import re
import secrets
import threading
import time
from functools import wraps
from html import escape
from pathlib import Path

from flask import Flask, Response, jsonify, request
from sqlalchemy import create_engine, text

BASE = Path(__file__).parent
DATA = BASE / "data"
DATA.mkdir(exist_ok=True)

# ---------------- Database ----------------
# DATABASE_URL (Supabase session pooler) is used on Render.
# Without it, a local SQLite file is used (for testing only).
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
if not DATABASE_URL:
    DATABASE_URL = "sqlite:///" + str(DATA / "gateway.db")

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=3, max_overflow=2)

with engine.begin() as _c:
    _c.execute(text(
        "CREATE TABLE IF NOT EXISTS kv (name TEXT PRIMARY KEY, data TEXT NOT NULL)"
    ))
    for _n in ("devices", "messages", "commands"):
        _c.execute(text(
            "INSERT INTO kv (name, data) VALUES (:n, '{}') ON CONFLICT (name) DO NOTHING"
        ), {"n": _n})


def load(name):
    with engine.connect() as c:
        row = c.execute(text("SELECT data FROM kv WHERE name = :n"), {"n": name}).first()
    return json.loads(row[0]) if row else {}


def save(name, data):
    with engine.begin() as c:
        c.execute(text(
            "INSERT INTO kv (name, data) VALUES (:n, :d) "
            "ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data"
        ), {"n": name, "d": json.dumps(data)})


# ---------------- Config ----------------
OWNER_PASSWORD = os.environ.get("OWNER_PASSWORD", "changeme123")
ONLINE_SEC = 60        # device is offline if no heartbeat/SMS within this many seconds
MSG_KEEP = 300         # SMS kept per device
SLUG_RE = re.compile(r"^[a-z0-9_-]{3,32}$")
RESERVED = {"api", "device", "owner", "health", "favicon.ico"}

LOCK = threading.Lock()
app = Flask(__name__)


# ---------------- Helpers ----------------

def now():
    return time.time()


def guess_otp(body):
    m = re.search(r"\b\d{4,8}\b", body or "")
    return m.group(0) if m else None


def err(msg, code=400):
    return jsonify({"error": msg}), code


def default_slug(device_id):
    s = device_id.lower()
    return s if SLUG_RE.match(s) and s not in RESERVED else "dev-" + secrets.token_hex(3)


def public(d):
    return {k: v for k, v in d.items() if k != "token"}


# ---------------- Auth ----------------

def owner_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        pw = request.headers.get("X-Owner-Password", "")
        if not secrets.compare_digest(pw, OWNER_PASSWORD):
            return err("invalid owner password", 401)
        return fn(*args, **kwargs)
    return wrapper


def device_auth(device_id, token, need_active=True):
    """Checks device id and token. Call inside LOCK."""
    d = load("devices").get(device_id or "")
    if not d or not secrets.compare_digest(d.get("token", ""), token or ""):
        return None, err("invalid device id or token", 401)
    if need_active and d.get("status") != "active":
        return None, err("device is pending approval or blocked", 403)
    return d, None


# =================================================================
# DEVICE ROUTES (called by the Android app)
# =================================================================

@app.post("/device/register")
def device_register():
    b = request.get_json(silent=True) or {}
    device_id = (b.get("device_id") or "").strip()
    token = b.get("token") or ""
    if not device_id or len(token) < 16:
        return err("device_id and token (16+ chars) are required")
    with LOCK:
        devices = load("devices")
        d = devices.get(device_id)
        if d and not secrets.compare_digest(d["token"], token):
            return err("this device_id is registered with another token", 409)
        if not d:
            d = {"device_id": device_id, "token": token, "slug": default_slug(device_id),
                 "status": "pending", "created_at": now(), "last_seen": 0, "battery": None}
        d["phone_number"] = (b.get("phone_number") or d.get("phone_number") or "").strip()
        d["name"] = b.get("name") or d.get("name") or "Device"
        d["model"] = b.get("model") or d.get("model") or ""
        devices[device_id] = d
        save("devices", devices)
    return jsonify({"ok": True, "status": d["status"], "slug": d["slug"]})


@app.post("/device/heartbeat")
def device_heartbeat():
    b = request.get_json(silent=True) or {}
    with LOCK:
        d, e = device_auth(b.get("device_id"), b.get("token"), need_active=False)
        if e:
            return e
        devices = load("devices")
        dev = devices[d["device_id"]]
        dev["last_seen"] = now()
        if b.get("battery") is not None:
            dev["battery"] = b["battery"]
        if b.get("phone_number"):
            dev["phone_number"] = b["phone_number"].strip()
        save("devices", devices)
    return jsonify({"ok": True, "status": d["status"]})


@app.post("/device/sms")
def device_sms():
    b = request.get_json(silent=True) or {}
    with LOCK:
        d, e = device_auth(b.get("device_id"), b.get("token"))
        if e:
            return e
        body_text = b.get("body", "")
        msgs = load("messages")
        arr = msgs.get(d["device_id"], [])
        arr.insert(0, {"id": secrets.token_hex(5), "from": b.get("from", ""), "body": body_text,
                       "ts": now(), "otp": guess_otp(body_text)})
        msgs[d["device_id"]] = arr[:MSG_KEEP]
        save("messages", msgs)

        devices = load("devices")
        devices[d["device_id"]]["last_seen"] = now()
        save("devices", devices)
    return jsonify({"ok": True})


@app.get("/device/poll")
def device_poll():
    """The app polls this every few seconds to pick up queued SMS commands."""
    with LOCK:
        d, e = device_auth(request.args.get("device_id"), request.args.get("token"))
        if e:
            return e
        cmds = load("commands")
        out = []
        for cid, c in cmds.items():
            if c["device_id"] == d["device_id"] and c["status"] == "queued":
                c["status"] = "sent"
                out.append({"id": cid, "action": c["action"], **c["payload"]})
        save("commands", cmds)
    return jsonify(out)


@app.post("/device/result")
def device_result():
    b = request.get_json(silent=True) or {}
    with LOCK:
        d, e = device_auth(b.get("device_id"), b.get("token"))
        if e:
            return e
        cmds = load("commands")
        c = cmds.get(b.get("command_id", ""))
        if not c or c["device_id"] != d["device_id"]:
            return err("command not found", 404)
        c["status"] = "done" if b.get("ok") else "failed"
        c["result"] = {"ok": bool(b.get("ok")), "error": b.get("error", "")}
        c["finished_at"] = now()
        save("commands", cmds)
    return jsonify({"ok": True})


# =================================================================
# OWNER APIs (header: X-Owner-Password)
# =================================================================

@app.post("/owner/login")
def owner_login():
    b = request.get_json(silent=True) or {}
    if not secrets.compare_digest(b.get("password", ""), OWNER_PASSWORD):
        return err("invalid password", 401)
    return jsonify({"ok": True})


@app.get("/api/devices")
@owner_required
def api_devices():
    t = now()
    out = []
    for d in load("devices").values():
        item = public(d)
        item["online"] = (t - d.get("last_seen", 0)) < ONLINE_SEC
        out.append(item)
    return jsonify(sorted(out, key=lambda x: x.get("created_at", 0)))


@app.post("/api/devices/<device_id>/<action>")
@owner_required
def api_device_action(device_id, action):
    b = request.get_json(silent=True) or {}
    with LOCK:
        devices = load("devices")
        d = devices.get(device_id)
        if not d:
            return err("device not found", 404)

        if action == "approve":
            d["status"] = "active"
        elif action == "block":
            d["status"] = "blocked"
        elif action == "slug":
            s = (b.get("slug") or "").strip().lower()
            if not SLUG_RE.match(s) or s in RESERVED:
                return err("slug must be 3-32 chars of a-z, 0-9, - or _, and not reserved")
            if any(x.get("slug") == s for k, x in devices.items() if k != device_id):
                return err("this slug is already in use", 409)
            d["slug"] = s
        elif action == "delete":
            devices.pop(device_id)
            save("devices", devices)
            return jsonify({"ok": True})
        else:
            return err("action must be approve | block | slug | delete")

        save("devices", devices)
    return jsonify({"ok": True, "device": public(d)})


@app.get("/api/devices/<device_id>/messages")
@owner_required
def api_device_messages(device_id):
    since = float(request.args.get("since", 0) or 0)
    msgs = load("messages").get(device_id, [])
    return jsonify([m for m in msgs if m["ts"] > since][:100])


@app.get("/api/live")
@owner_required
def api_live():
    """Live SMS from all devices. The panel calls this every 2 seconds."""
    devices = load("devices")
    rows = []
    for dev_id, arr in load("messages").items():
        dev = devices.get(dev_id, {})
        for m in arr:
            rows.append({**m, "device_id": dev_id,
                         "device_name": dev.get("name", dev_id),
                         "slug": dev.get("slug", dev_id)})
    rows.sort(key=lambda x: x["ts"], reverse=True)
    return jsonify(rows[:200])


@app.post("/api/send")
@owner_required
def api_send():
    """Queues an SMS from a chosen device. The device picks it up on its next poll."""
    b = request.get_json(silent=True) or {}
    device_id = b.get("device_id") or ""
    to = (b.get("to") or "").strip()
    message = (b.get("message") or "").strip()
    if not (device_id and to and message):
        return err("device_id, to and message are required")
    with LOCK:
        d = load("devices").get(device_id)
        if not d:
            return err("device not found", 404)
        if d.get("status") != "active":
            return err("device is not active", 403)
        cid = secrets.token_hex(6)
        cmds = load("commands")
        cmds[cid] = {"device_id": device_id, "action": "sms",
                     "payload": {"to": to, "message": message},
                     "status": "queued", "created_at": now(), "result": None}
        save("commands", cmds)
    return jsonify({"command_id": cid, "status": "queued"})


@app.get("/api/command/<cid>")
@owner_required
def api_command(cid):
    c = load("commands").get(cid)
    if not c:
        return err("not found", 404)
    return jsonify({"id": cid, **c})


@app.get("/api/sends")
@owner_required
def api_sends():
    """Recent SMS sends (newest first) for the send history panel."""
    devices = load("devices")
    rows = []
    for cid, c in load("commands").items():
        if c.get("action") != "sms":
            continue
        dev = devices.get(c["device_id"], {})
        rows.append({
            "id": cid,
            "device_id": c["device_id"],
            "device_name": dev.get("name", c["device_id"]),
            "to": c["payload"].get("to", ""),
            "message": c["payload"].get("message", ""),
            "status": c.get("status", ""),
            "error": (c.get("result") or {}).get("error", ""),
            "created_at": c.get("created_at", 0),
        })
    rows.sort(key=lambda x: x["created_at"], reverse=True)
    return jsonify(rows[:50])


@app.get("/health")
def health():
    return jsonify({"ok": True, "time": now()})


# =================================================================
# LIVE OTP PAGE: /<slug>   (example: /device1vanshx)
# =================================================================

DEVICE_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__DEVICE_NAME__ · Live</title>
<style>
:root{--bg:#07090d;--panel:#0f131b;--line:#1f2633;--txt:#e9edf5;--sub:#8b96a8;--ok:#36d399}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font-family:system-ui,Segoe UI,Roboto,sans-serif}
.top{padding:18px 22px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px}
.wrap{max-width:720px;margin:0 auto;padding:22px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:12px;animation:in .45s ease}
@keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.otp{font-size:28px;font-weight:800;color:var(--ok);letter-spacing:3px}
.sub{color:var(--sub);font-size:12px;margin-top:4px}
.pulse{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok);animation:p 1.2s infinite}
@keyframes p{50%{opacity:.25}}
.hidden{display:none !important}
input,button{background:#000;color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:10px 14px;font-size:14px}
button{cursor:pointer}
</style></head>
<body>
<div class="top">
  <div><b>__DEVICE_NAME__</b><div class="sub">ID __DEVICE_ID__ · __PHONE__</div></div>
  <span class="pulse" title="live"></span>
</div>
<div class="wrap">
  <div id="gate" class="card hidden">
    <div class="sub" style="margin-bottom:8px">Owner password</div>
    <input id="pw" type="password" placeholder="owner password" onkeydown="if(event.key==='Enter')unlock()">
    <button onclick="unlock()">Unlock</button>
  </div>
  <div id="feed"></div>
</div>
<script>
const DEVICE_ID = "__DEVICE_ID__";
let PW = sessionStorage.getItem('dg_pw') || '';
let since = 0;
const seen = new Set();
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function unlock(){
  PW = document.getElementById('pw').value;
  sessionStorage.setItem('dg_pw', PW);
  document.getElementById('gate').classList.add('hidden');
  start();
}
async function poll(){
  try{
    const r = await fetch(`/api/devices/${encodeURIComponent(DEVICE_ID)}/messages?since=${since}`,
                          {headers:{'X-Owner-Password':PW}});
    if(r.status===401){
      sessionStorage.removeItem('dg_pw');
      document.getElementById('gate').classList.remove('hidden');
      return;
    }
    const rows = await r.json();
    rows.reverse().forEach(m => {
      if(seen.has(m.id)) return;
      seen.add(m.id);
      since = Math.max(since, m.ts);
      const el = document.createElement('div');
      el.className = 'card';
      el.innerHTML = (m.otp ? `<div class="otp">${esc(m.otp)}</div>` : '') +
        `<div>${esc(m.body)}</div><div class="sub">${esc(m.from)} · ${new Date(m.ts*1000).toLocaleTimeString()}</div>`;
      document.getElementById('feed').prepend(el);
    });
  }catch(e){}
}
let timer = null;
function start(){ poll(); if(!timer) timer = setInterval(poll, 2000); }
if(PW){ start(); } else { document.getElementById('gate').classList.remove('hidden'); }
</script>
</body></html>
"""


@app.get("/<slug>")
def device_page(slug):
    if slug in RESERVED:
        return err("not found", 404)
    dev = next((d for d in load("devices").values() if d.get("slug") == slug), None)
    if not dev:
        return err("device not found", 404)
    html = (DEVICE_PAGE
            .replace("__DEVICE_NAME__", escape(dev.get("name", "Device")))
            .replace("__DEVICE_ID__", escape(dev["device_id"]))
            .replace("__PHONE__", escape(dev.get("phone_number") or "no number")))
    return Response(html, mimetype="text/html")


# =================================================================
# OWNER WEB PANEL (/)
# =================================================================

OWNER_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Gateway · Owner</title>
<style>
:root{
  --bg:#05070b; --panel:#0c1119; --panel2:#111826; --line:#1d2636;
  --txt:#eef2f8; --sub:#8a96ab; --ok:#34d399; --bad:#ff5f6d; --warn:#f6b84a;
  --acc:#6d8cff; --acc2:#9d6bff; --glow:rgba(52,211,153,.35);
}
*{box-sizing:border-box}
.hidden{display:none !important}
body{margin:0;min-height:100vh;color:var(--txt);
  font-family:Inter,ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif;
  background:radial-gradient(1200px 600px at 10% -10%,rgba(109,140,255,.12),transparent 60%),
             radial-gradient(900px 500px at 110% 0%,rgba(157,107,255,.10),transparent 60%),var(--bg)}
header{position:sticky;top:0;z-index:10;display:flex;align-items:center;gap:14px;padding:16px 28px;
  background:rgba(5,7,11,.75);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.logo{width:36px;height:36px;border-radius:11px;position:relative;
  background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:0 8px 24px rgba(109,140,255,.35)}
.logo::after{content:"";position:absolute;inset:-3px;border-radius:14px;border:1px solid transparent;
  background:conic-gradient(from 0deg,var(--ok),transparent,var(--acc),transparent,var(--ok)) border-box;
  -webkit-mask:linear-gradient(#000 0 0) padding-box,linear-gradient(#000 0 0);
  -webkit-mask-composite:xor;mask-composite:exclude;animation:spin 5s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
h1{font-size:16px;margin:0;font-weight:700;letter-spacing:.3px}
.live{margin-left:auto;display:flex;align-items:center;gap:8px;font-size:12px;color:var(--sub)}
.wrap{max-width:1220px;margin:0 auto;padding:26px 24px 60px}
.section-title{display:flex;align-items:center;gap:10px;margin:34px 0 14px;font-size:12px;color:var(--sub);
  text-transform:uppercase;letter-spacing:1.4px;font-weight:700}
.section-title::after{content:"";flex:1;height:1px;background:linear-gradient(90deg,var(--line),transparent)}
.card{background:linear-gradient(180deg,rgba(255,255,255,.025),transparent),var(--panel);
  border:1px solid var(--line);border-radius:16px;padding:18px;box-shadow:0 10px 30px rgba(0,0,0,.35);
  transition:border-color .2s,transform .2s,box-shadow .2s;animation:rise .5s ease both}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.card.hover:hover{border-color:var(--acc);transform:translateY(-3px);box-shadow:0 16px 40px rgba(109,140,255,.18)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}
.stat{position:relative;overflow:hidden}
.stat b{display:block;font-size:28px;font-weight:800;letter-spacing:-.5px;
  background:linear-gradient(135deg,#fff,var(--ok));-webkit-background-clip:text;background-clip:text;color:transparent}
.stat span{font-size:12px;color:var(--sub);text-transform:uppercase;letter-spacing:1px}
.stat::before{content:"";position:absolute;right:-30px;top:-30px;width:90px;height:90px;border-radius:50%;
  background:radial-gradient(circle,rgba(52,211,153,.18),transparent 70%)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px}
.dev-top{display:flex;align-items:center;gap:10px}
.avatar{width:38px;height:38px;border-radius:12px;display:grid;place-items:center;font-weight:800;font-size:14px;
  background:linear-gradient(135deg,#1b2436,#0c1119);border:1px solid var(--line)}
.dname{font-weight:700;font-size:15px}
.dot{width:8px;height:8px;border-radius:50%;background:#4b5566;display:inline-block}
.dot.on{background:var(--ok);box-shadow:0 0 0 4px rgba(52,211,153,.15),0 0 12px var(--ok)}
.sub{color:var(--sub);font-size:12px;margin-top:6px;word-break:break-all}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:11px;padding:3px 10px;border-radius:999px;
  border:1px solid var(--line);color:var(--sub);text-transform:uppercase;letter-spacing:.6px;font-weight:600}
.pill.pending{color:var(--warn);border-color:rgba(246,184,74,.45);background:rgba(246,184,74,.07)}
.pill.active,.pill.done,.pill.on{color:var(--ok);border-color:rgba(52,211,153,.45);background:rgba(52,211,153,.07)}
.pill.blocked,.pill.failed{color:var(--bad);border-color:rgba(255,95,109,.45);background:rgba(255,95,109,.07)}
.pill.queued,.pill.sent{color:var(--acc);border-color:rgba(109,140,255,.45);background:rgba(109,140,255,.07)}
input,select,textarea{width:100%;background:#05070b;color:var(--txt);border:1px solid var(--line);border-radius:12px;
  padding:11px 13px;font-size:14px;outline:none;font-family:inherit;transition:border-color .2s,box-shadow .2s}
input:focus,select:focus,textarea:focus{border-color:var(--ok);box-shadow:0 0 0 3px rgba(52,211,153,.15)}
textarea{resize:vertical;min-height:90px}
label{display:block;font-size:11px;color:var(--sub);text-transform:uppercase;letter-spacing:1px;margin:0 0 6px}
.field{margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
button{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:12px;padding:10px 16px;
  cursor:pointer;font-size:13px;font-weight:600;transition:transform .12s,border-color .2s,background .2s;font-family:inherit}
button:hover{border-color:var(--acc)}
button:active{transform:scale(.97)}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;color:#fff;
  box-shadow:0 8px 22px rgba(109,140,255,.3)}
button.primary:hover{filter:brightness(1.08)}
button.ok{background:linear-gradient(135deg,#10b981,#34d399);border:none;color:#04150e}
button.danger:hover{border-color:var(--bad);color:var(--bad)}
button.ghost{background:transparent}
button.sm{padding:6px 11px;font-size:12px;border-radius:10px}
a.btn{text-decoration:none;color:var(--txt);background:var(--panel2);border:1px solid var(--line);
  border-radius:12px;padding:10px 16px;font-size:13px;font-weight:600}
a.btn:hover{border-color:var(--acc)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:12px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--sub);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:1px}
tbody tr{transition:background .2s}
tbody tr:hover{background:rgba(255,255,255,.02)}
.otpv{color:var(--ok);font-weight:800;letter-spacing:1.5px}
.tablewrap{overflow:auto;border-radius:12px}
.empty{color:var(--sub);text-align:center;padding:26px 8px;font-size:13px}
/* endpoints */
.ep-group{margin-bottom:22px}
.ep-group h3{font-size:12px;color:var(--sub);text-transform:uppercase;letter-spacing:1.2px;margin:0 0 12px;font-weight:700}
.ep-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:12px}
.ep{background:linear-gradient(180deg,rgba(255,255,255,.02),transparent),#070a10;border:1px solid var(--line);
  border-radius:14px;padding:14px;transition:border-color .2s}
.ep:hover{border-color:rgba(109,140,255,.5)}
.ep-head{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.m{font-size:10px;font-weight:800;padding:4px 8px;border-radius:7px;letter-spacing:.8px}
.m.GET{background:rgba(109,140,255,.15);color:#9bb0ff}
.m.POST{background:rgba(52,211,153,.13);color:var(--ok)}
.ep-path{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;color:var(--txt);word-break:break-all;flex:1}
.ep-desc{font-size:12px;color:var(--sub);margin-bottom:10px}
.ep-body{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px;color:var(--ok);background:#000;
  border:1px solid rgba(52,211,153,.25);border-radius:10px;padding:10px;white-space:pre-wrap;word-break:break-all;margin:0 0 10px}
.ep .copy{width:100%}
.toast{position:fixed;bottom:24px;right:24px;z-index:60;min-width:220px;padding:13px 16px;border-radius:14px;
  background:rgba(17,24,38,.92);backdrop-filter:blur(10px);border:1px solid var(--line);box-shadow:0 20px 40px rgba(0,0,0,.5);
  display:none;font-size:13px;animation:rise .3s ease}
.toast.ok{border-color:rgba(52,211,153,.6)} .toast.bad{border-color:rgba(255,95,109,.6)}
.drawer{background:linear-gradient(180deg,rgba(109,140,255,.06),transparent),var(--panel);border:1px solid var(--acc);
  border-radius:16px;padding:20px;margin-top:14px}
.detail-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.detail-head b{font-size:20px}
.detail-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}
.send-card{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media (max-width:760px){.send-card{grid-template-columns:1fr}}
.counter{font-size:11px;color:var(--sub);text-align:right;margin-top:-8px;margin-bottom:10px}
.status-line{margin-top:12px;font-size:13px;color:var(--sub);min-height:20px}
#login{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
#login .card{width:360px;text-align:center}
#login .logo{margin:0 auto 16px;width:52px;height:52px;border-radius:16px}
</style></head>
<body>

<div id="login">
  <div class="card">
    <div class="logo"></div>
    <h1 style="margin-bottom:6px">Device Gateway</h1>
    <div class="sub" style="margin:0 0 18px">Enter owner password to continue</div>
    <div class="field" style="text-align:left"><label>Password</label>
      <input id="pw" type="password" placeholder="••••••••" onkeydown="if(event.key==='Enter')login()">
    </div>
    <button class="primary" style="width:100%" onclick="login()">Sign in</button>
  </div>
</div>

<div id="app" class="hidden">
<header>
  <div class="logo"></div>
  <h1>Device Gateway · Owner</h1>
  <div class="live"><span class="dot on"></span><span>Live · refresh 2s</span></div>
</header>

<div class="wrap">

  <div class="section-title">Overview</div>
  <div class="stats" id="stats"></div>

  <div class="section-title">Devices</div>
  <div class="grid" id="devices"></div>
  <div id="detail" class="drawer hidden"></div>

  <div class="section-title">Live SMS</div>
  <div class="card">
    <div class="row" style="margin-bottom:14px">
      <div style="flex:1;min-width:220px">
        <select id="liveDev" onchange="refreshLive()"><option value="">All devices</option></select>
      </div>
      <span class="sub" style="margin:0">Auto-refreshes every 2 seconds</span>
    </div>
    <div class="tablewrap">
      <table>
        <thead><tr><th>Time</th><th>Device</th><th>From</th><th>Message</th><th>OTP</th></tr></thead>
        <tbody id="liveRows"></tbody>
      </table>
    </div>
  </div>

  <div class="section-title">Send SMS</div>
  <div class="card">
    <div class="send-card">
      <div>
        <div class="field"><label>Device</label><select id="sendDev"></select></div>
        <div class="field"><label>Recipient number</label><input id="sendTo" placeholder="+91 98765 43210"></div>
        <div class="field">
          <label>Message</label>
          <textarea id="sendMsg" maxlength="480" placeholder="Type your message..." oninput="countChars()"></textarea>
          <div class="counter" id="counter">0 / 480</div>
        </div>
        <button class="primary" style="width:100%" id="sendBtn" onclick="sendSms()">Send SMS</button>
        <div class="status-line" id="sendStatus"></div>
      </div>
      <div>
        <label>Recent sends</label>
        <div class="tablewrap">
          <table>
            <thead><tr><th>Time</th><th>To</th><th>Device</th><th>Status</th></tr></thead>
            <tbody id="sendRows"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <div class="section-title">API endpoints</div>
  <div class="row" style="margin-bottom:14px">
    <button class="ghost" onclick="copyAll()">Copy all endpoints</button>
    <span class="sub" style="margin:0">Base URL: <span id="baseUrl"></span></span>
  </div>
  <div id="endpoints"></div>

</div>
</div>
<div class="toast" id="toast"></div>

<script>
let PW = sessionStorage.getItem('dg_pw') || '';
let started = false, selected = null, devCache = [], optsKey = '';
const $ = id => document.getElementById(id);
const BASE = location.origin;

function toast(msg, ok=true){
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast ' + (ok ? 'ok' : 'bad');
  t.style.display = 'block';
  clearTimeout(t._h);
  t._h = setTimeout(() => t.style.display = 'none', 2800);
}
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function ago(ts){
  if(!ts) return '-';
  const s = Math.max(0, Math.round(Date.now()/1000 - ts));
  if(s < 60) return s + 's ago';
  if(s < 3600) return Math.round(s/60) + 'm ago';
  return new Date(ts*1000).toLocaleTimeString();
}

async function api(path, opts={}){
  opts.headers = Object.assign({'Content-Type':'application/json','X-Owner-Password':PW}, opts.headers||{});
  const r = await fetch(path, opts);
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.error || 'Request failed');
  return j;
}

async function login(){
  PW = $('pw').value;
  try{
    await api('/owner/login', {method:'POST', body: JSON.stringify({password: PW})});
    sessionStorage.setItem('dg_pw', PW);
    enter();
  }catch(e){ toast('Invalid password', false); }
}

function enter(){
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  if(started) return;
  started = true;
  $('baseUrl').textContent = BASE;
  renderEndpoints();
  refreshAll();
  setInterval(refreshAll, 2000);
}

function refreshAll(){
  refreshDevices();
  refreshLive();
  refreshSends();
}

async function refreshDevices(){
  try{
    devCache = await api('/api/devices');
    const online = devCache.filter(d => d.online).length;
    const active = devCache.filter(d => d.status === 'active').length;
    const pending = devCache.filter(d => d.status === 'pending').length;
    $('stats').innerHTML = [
      ['Devices', devCache.length], ['Online', online], ['Active', active], ['Pending', pending]
    ].map(([k,v]) => `<div class="card stat"><b>${v}</b><span>${k}</span></div>`).join('');

    $('devices').innerHTML = devCache.map((d, i) => `
      <div class="card hover dev" style="animation-delay:${i*40}ms;cursor:pointer;${selected===d.device_id?'border-color:var(--acc)':''}"
           onclick="selectDevice('${esc(d.device_id)}')">
        <div class="dev-top">
          <div class="avatar">${esc((d.name||'D').slice(0,2).toUpperCase())}</div>
          <div style="flex:1;min-width:0">
            <div class="dname">${esc(d.name)}</div>
            <div class="sub" style="margin-top:2px"><span class="dot ${d.online?'on':''}"></span>
              &nbsp;${d.online ? 'Online' : 'Offline'} · battery ${esc(d.battery ?? '--')}%</div>
          </div>
          <span class="pill ${esc(d.status)}">${esc(d.status)}</span>
        </div>
        <div class="sub">📱 ${esc(d.phone_number || 'no number')}</div>
        <div class="sub">ID ${esc(d.device_id)}</div>
        <div class="sub">Live page: /${esc(d.slug)}</div>
      </div>`).join('') || '<div class="card empty">No devices yet. They appear here as soon as the app registers.</div>';

    const active2 = devCache.filter(d => d.status === 'active');
    const opts = active2.map(d => `<option value="${esc(d.device_id)}">${esc(d.name)} (${esc(d.phone_number || d.device_id)})</option>`).join('');
    if(opts !== optsKey){
      optsKey = opts;
      const cur = $('liveDev').value;
      $('sendDev').innerHTML = opts || '<option value="">No active device</option>';
      $('liveDev').innerHTML = '<option value="">All devices</option>' + opts;
      $('liveDev').value = cur;
    }
    if(selected) renderDetail();
  }catch(e){}
}

function selectDevice(id){
  selected = id;
  $('detail').classList.remove('hidden');
  renderDetail();
  refreshDevices();
}

function renderDetail(){
  const d = devCache.find(x => x.device_id === selected);
  if(!d){ $('detail').classList.add('hidden'); selected = null; return; }
  $('detail').innerHTML = `
    <div class="detail-head">
      <b>${esc(d.name)}</b>
      <span class="pill ${esc(d.status)}">${esc(d.status)}</span>
      <span class="pill ${d.online?'on':''}">${d.online?'online':'offline'}</span>
    </div>
    <div class="sub">📱 ${esc(d.phone_number || '-')} · model ${esc(d.model || '-')} · ID ${esc(d.device_id)}</div>
    <div class="detail-actions">
      ${d.status !== 'active' ? `<button class="ok sm" onclick="act('approve')">Approve</button>` : ''}
      ${d.status !== 'blocked' ? `<button class="sm" onclick="act('block')">Block</button>` : ''}
      <button class="danger sm" onclick="act('delete')">Delete</button>
    </div>
    <div class="row" style="margin-top:14px">
      <input id="slugIn" value="${esc(d.slug)}" placeholder="slug" style="max-width:280px">
      <button class="sm" onclick="setSlug()">Save slug</button>
      <a class="btn" href="/${esc(d.slug)}" target="_blank">Open live OTP page</a>
    </div>`;
}

async function act(action){
  if(!selected) return;
  if(action === 'delete' && !confirm('Delete this device and its data from the panel?')) return;
  try{
    await api(`/api/devices/${encodeURIComponent(selected)}/${action}`, {method:'POST'});
    toast('Done: ' + action);
    if(action === 'delete'){ selected = null; $('detail').classList.add('hidden'); }
    refreshDevices();
  }catch(e){ toast(e.message, false); }
}

async function setSlug(){
  try{
    const slug = $('slugIn').value.trim().toLowerCase();
    await api(`/api/devices/${encodeURIComponent(selected)}/slug`, {method:'POST', body: JSON.stringify({slug})});
    toast('Slug saved: /' + slug);
    refreshDevices();
  }catch(e){ toast(e.message, false); }
}

async function refreshLive(){
  try{
    const dev = $('liveDev').value;
    const rows = await api('/api/live');
    const list = rows.filter(m => !dev || m.device_id === dev);
    $('liveRows').innerHTML = list.map(m => `
      <tr>
        <td class="sub" style="margin:0">${new Date(m.ts*1000).toLocaleTimeString()}</td>
        <td>${esc(m.device_name)}</td>
        <td>${esc(m.from)}</td>
        <td>${esc(m.body)}</td>
        <td class="otpv">${esc(m.otp || '')}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="empty">No SMS yet.</td></tr>';
  }catch(e){}
}

async function refreshSends(){
  try{
    const rows = await api('/api/sends');
    $('sendRows').innerHTML = rows.map(s => `
      <tr>
        <td class="sub" style="margin:0">${ago(s.created_at)}</td>
        <td>${esc(s.to)}</td>
        <td>${esc(s.device_name)}</td>
        <td><span class="pill ${esc(s.status)}">${esc(s.status)}</span>
            ${s.error ? `<div class="sub">${esc(s.error)}</div>` : ''}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty">No sends yet.</td></tr>';
  }catch(e){}
}

function countChars(){
  const n = $('sendMsg').value.length;
  $('counter').textContent = n + ' / 480';
}

async function sendSms(){
  const device_id = $('sendDev').value;
  const to = $('sendTo').value.trim();
  const message = $('sendMsg').value.trim();
  if(!device_id || !to || !message){ toast('Pick a device and fill number and message', false); return; }
  const btn = $('sendBtn');
  btn.disabled = true;
  $('sendStatus').textContent = 'Queued. Waiting for the device...';
  try{
    const r = await api('/api/send', {method:'POST', body: JSON.stringify({device_id, to, message})});
    for(let i = 0; i < 25; i++){
      await new Promise(s => setTimeout(s, 1000));
      const c = await api('/api/command/' + r.command_id);
      if(c.status === 'done'){
        $('sendStatus').textContent = 'Sent successfully.';
        toast('SMS sent');
        $('sendMsg').value = ''; countChars();
        refreshSends();
        return;
      }
      if(c.status === 'failed'){
        const e = (c.result && c.result.error) || 'Send failed';
        $('sendStatus').textContent = 'Failed: ' + e;
        toast('Failed: ' + e, false);
        refreshSends();
        return;
      }
    }
    $('sendStatus').textContent = 'The device has not replied yet. It will send when it polls.';
    toast('Still queued', false);
  }catch(e){
    toast(e.message, false);
  }finally{
    btn.disabled = false;
    refreshSends();
  }
}

// ---- Endpoints: one box per endpoint ----
function endpointGroups(){
  return [
    {title: 'Device (Android app)', items: [
      {m:'POST', p:'/device/register', d:'Register a phone. Returns its status (pending or active).',
       b:'{"device_id":"...","token":"16+ chars","phone_number":"+91...","name":"...","model":"..."}'},
      {m:'POST', p:'/device/heartbeat', d:'Keep-alive. Send battery and phone number every 30-60 s.',
       b:'{"device_id":"...","token":"...","battery":80,"phone_number":"+91..."}'},
      {m:'POST', p:'/device/sms', d:'Forward an incoming SMS to the server.',
       b:'{"device_id":"...","token":"...","from":"VM-HDFC","body":"Your OTP is 123456"}'},
      {m:'GET',  p:'/device/poll?device_id=...&token=...', d:'Fetch queued SMS commands for this phone.', b:null},
      {m:'POST', p:'/device/result', d:'Report whether a queued SMS was sent.',
       b:'{"device_id":"...","token":"...","command_id":"...","ok":true,"error":""}'},
    ]},
    {title: 'Owner (header X-Owner-Password)', items: [
      {m:'POST', p:'/owner/login', d:'Check the owner password.', b:'{"password":"..."}'},
      {m:'GET',  p:'/api/devices', d:'All devices with online status.', b:null},
      {m:'POST', p:'/api/devices/<device_id>/approve', d:'Activate a pending device.', b:null},
      {m:'POST', p:'/api/devices/<device_id>/block', d:'Block a device.', b:null},
      {m:'POST', p:'/api/devices/<device_id>/slug', d:'Change the live OTP page name.', b:'{"slug":"device1vanshx"}'},
      {m:'POST', p:'/api/devices/<device_id>/delete', d:'Delete a device and its data.', b:null},
      {m:'GET',  p:'/api/devices/<device_id>/messages?since=0', d:'SMS of one device.', b:null},
      {m:'GET',  p:'/api/live', d:'Latest 200 SMS from all devices.', b:null},
      {m:'POST', p:'/api/send', d:'Queue an SMS from an active device.', b:'{"device_id":"...","to":"+91...","message":"..."}'},
      {m:'GET',  p:'/api/command/<command_id>', d:'Status of one queued SMS.', b:null},
      {m:'GET',  p:'/api/sends', d:'Recent SMS sends (last 50).', b:null},
    ]},
    {title: 'Public', items: [
      {m:'GET', p:'/', d:'Owner panel.', b:null},
      {m:'GET', p:'/<slug>', d:'Live OTP page for a device, e.g. /device1vanshx.', b:null},
      {m:'GET', p:'/health', d:'Health check. Use it for keep-alive pings.', b:null},
    ]},
  ];
}

function renderEndpoints(){
  const groups = endpointGroups();
  $('endpoints').innerHTML = groups.map(g => `
    <div class="ep-group">
      <h3>${esc(g.title)}</h3>
      <div class="ep-grid">
        ${g.items.map(it => {
          const full = BASE + it.p;
          return `
          <div class="ep">
            <div class="ep-head">
              <span class="m ${it.m}">${it.m}</span>
              <span class="ep-path">${esc(it.p)}</span>
            </div>
            <div class="ep-desc">${esc(it.d)}</div>
            ${it.b ? `<pre class="ep-body">${esc(it.b)}</pre>` : ''}
            <button class="copy sm" onclick="copyText('${esc(full)}')">Copy URL</button>
          </div>`;
        }).join('')}
      </div>
    </div>`).join('');
}

function copyText(t){
  navigator.clipboard.writeText(t)
    .then(() => toast('Copied'))
    .catch(() => toast('Copy failed', false));
}

function copyAll(){
  const lines = [];
  endpointGroups().forEach(g => {
    lines.push('== ' + g.title + ' ==');
    g.items.forEach(it => {
      lines.push(it.m + ' ' + BASE + it.p);
      if(it.b) lines.push('  body: ' + it.b);
    });
    lines.push('');
  });
  copyText(lines.join('\n'));
}

// Auto login if password is stored for this session
if(PW){
  api('/owner/login', {method:'POST', body: JSON.stringify({password: PW})})
    .then(enter)
    .catch(() => sessionStorage.removeItem('dg_pw'));
}
</script>
</body></html>
"""


@app.get("/")
def owner_panel():
    return Response(OWNER_HTML, mimetype="text/html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    app.run(host="0.0.0.0", port=port, debug=False)
