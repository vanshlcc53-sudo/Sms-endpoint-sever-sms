# app.py — Device Gateway: owner panel + live SMS + send SMS (Postgres/Supabase)
# Render Start Command:  gunicorn --workers 1 --threads 8 app:app
# Render Environment:
#   DATABASE_URL = postgresql://postgres.urlxnxdhtgiemhevctew:PASSWORD@aws-1-eu-central-1.pooler.supabase.com:5432/postgres
#   OWNER_PASSWORD = vanshx6942   (ya apna naya password)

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
# Render par DATABASE_URL (Supabase session pooler) se connect hoga.
# Agar DATABASE_URL na ho to local SQLite file banegi (sirf test ke liye).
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
OWNER_PASSWORD = os.environ.get("OWNER_PASSWORD", "vanshx6942")
ONLINE_SEC = 60        # itni der me heartbeat/sms na aaye to offline
MSG_KEEP = 300         # har device ke liye last 300 SMS
SLUG_RE = re.compile(r"^[a-z0-9_-]{3,32}$")
RESERVED = {"api", "device", "owner", "health", "favicon.ico"}

LOCK = threading.Lock()
app = Flask(__name__)


# ---------------- Helpers ----------------

def now():
    return time.time()


def guess_otp(text_body):
    m = re.search(r"\b\d{4,8}\b", text_body or "")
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
            return err("galat owner password", 401)
        return fn(*args, **kwargs)
    return wrapper


def device_auth(device_id, token, need_active=True):
    """Device ka token check karta hai. LOCK ke andar call karo."""
    d = load("devices").get(device_id or "")
    if not d or not secrets.compare_digest(d.get("token", ""), token or ""):
        return None, err("invalid device id ya token", 401)
    if need_active and d.get("status") != "active":
        return None, err("owner approval pending hai ya device block hai", 403)
    return d, None


# =================================================================
# DEVICE ROUTES (APK ye call karta hai)
# =================================================================

@app.post("/device/register")
def device_register():
    b = request.get_json(silent=True) or {}
    device_id = (b.get("device_id") or "").strip()
    token = b.get("token") or ""
    if not device_id or len(token) < 16:
        return err("device_id aur token (16+ chars) zaruri hain")
    with LOCK:
        devices = load("devices")
        d = devices.get(device_id)
        if d and not secrets.compare_digest(d["token"], token):
            return err("ye device_id kisi aur token se registered hai", 409)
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
    """APK har 3-5 second me ye call karega. Queued SMS commands yaha milenge."""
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
            return err("command nahi mila", 404)
        c["status"] = "done" if b.get("ok") else "failed"
        c["result"] = {"ok": bool(b.get("ok")), "error": b.get("error", "")}
        c["finished_at"] = now()
        save("commands", cmds)
    return jsonify({"ok": True})


# =================================================================
# OWNER APIs (header X-Owner-Password)
# =================================================================

@app.post("/owner/login")
def owner_login():
    b = request.get_json(silent=True) or {}
    if not secrets.compare_digest(b.get("password", ""), OWNER_PASSWORD):
        return err("galat password", 401)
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
            return err("device nahi mila", 404)

        if action == "approve":
            d["status"] = "active"
        elif action == "block":
            d["status"] = "blocked"
        elif action == "slug":
            s = (b.get("slug") or "").strip().lower()
            if not SLUG_RE.match(s) or s in RESERVED:
                return err("slug 3-32 chars, sirf a-z 0-9 - _ ho, aur reserved naam na ho")
            if any(x.get("slug") == s for k, x in devices.items() if k != device_id):
                return err("ye slug pehle se use ho raha hai", 409)
            d["slug"] = s
        elif action == "delete":
            devices.pop(device_id)
            save("devices", devices)
            return jsonify({"ok": True})
        else:
            return err("action: approve | block | slug | delete")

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
    """Sab devices ka live SMS. Panel har 2 second me ye call karta hai."""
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
    """Owner ke web se kisi number par SMS: device par command queue hoti hai."""
    b = request.get_json(silent=True) or {}
    device_id = b.get("device_id") or ""
    to = (b.get("to") or "").strip()
    message = (b.get("message") or "").strip()
    if not (device_id and to and message):
        return err("device_id, to, message zaruri hain")
    with LOCK:
        d = load("devices").get(device_id)
        if not d:
            return err("device nahi mila", 404)
        if d.get("status") != "active":
            return err("device active nahi hai", 403)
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


@app.get("/health")
def health():
    return jsonify({"ok": True, "time": now()})


# =================================================================
# LIVE OTP PAGE: https://tumhara-url/<slug>  (jaise /device1vanshx)
# =================================================================

DEVICE_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__DEVICE_NAME__ — Live</title>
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
    <div class="sub" style="margin-bottom:8px">Owner password daalo</div>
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
        return err("device nahi mila", 404)
    html = (DEVICE_PAGE
            .replace("__DEVICE_NAME__", escape(dev.get("name", "Device")))
            .replace("__DEVICE_ID__", escape(dev["device_id"]))
            .replace("__PHONE__", escape(dev.get("phone_number") or "number nahi")))
    return Response(html, mimetype="text/html")


# =================================================================
# OWNER WEB PANEL (/)
# =================================================================

OWNER_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Device Gateway — Owner</title>
<style>
:root{--bg:#0a0c10;--panel:#11151d;--panel2:#171c26;--line:#222a37;--txt:#eef1f6;--sub:#8b96a8;--ok:#36d399;--bad:#ff5d5d;--acc:#5b8cff;--acc2:#7c5bff;--warn:#f5b942}
*{box-sizing:border-box}
.hidden{display:none !important}
body{margin:0;background:var(--bg);color:var(--txt);font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:16px 26px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:5}
.logo{width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,var(--acc),var(--acc2))}
h1{font-size:16px;margin:0;font-weight:600}
.wrap{max-width:1180px;margin:0 auto;padding:24px}
h2{font-size:13px;color:var(--sub);font-weight:600;text-transform:uppercase;letter-spacing:1px;margin:22px 0 10px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px}
.dev{cursor:pointer;transition:border-color .15s,transform .15s}
.dev:hover,.dev.sel{border-color:var(--acc);transform:translateY(-2px)}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:6px;background:#555}
.dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.sub{color:var(--sub);font-size:12px;margin-top:4px}
.badge{font-size:11px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);margin-left:6px}
.badge.pending{color:var(--warn);border-color:var(--warn)}
.badge.active{color:var(--ok);border-color:var(--ok)}
.badge.blocked{color:var(--bad);border-color:var(--bad)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}
.stat b{display:block;font-size:22px;color:var(--ok)}
.stat span{font-size:12px;color:var(--sub)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px}
input,select,textarea{background:#000;color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:14px;outline:none;font-family:inherit}
input:focus,select:focus,textarea:focus{border-color:var(--ok)}
button{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:9px 14px;cursor:pointer;font-size:13px;transition:.15s}
button:hover{border-color:var(--acc)}
button.primary{background:linear-gradient(135deg,var(--acc),var(--acc2));border:none;color:#fff;font-weight:600}
button.danger:hover{border-color:var(--bad);color:var(--bad)}
a{color:var(--acc)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--sub);font-weight:500}
.otp{color:var(--ok);font-weight:700;letter-spacing:1px}
pre{background:#000;border:1px solid var(--ok);color:var(--ok);border-radius:12px;padding:14px;font-size:12px;white-space:pre-wrap;margin:0;max-height:420px;overflow:auto;user-select:none;-webkit-user-select:none}
.toast{position:fixed;bottom:22px;right:22px;background:var(--panel2);border:1px solid var(--line);padding:12px 16px;border-radius:10px;display:none;z-index:60;animation:in .25s ease}
@keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
#login{min-height:100vh;display:flex;align-items:center;justify-content:center}
#login .card{width:320px;text-align:center}
</style></head>
<body>

<div id="login">
  <div class="card">
    <div class="logo" style="margin:0 auto 14px"></div>
    <div class="sub" style="margin-bottom:10px">Owner password daalo</div>
    <input id="pw" type="password" placeholder="password" style="width:100%;text-align:center"
           onkeydown="if(event.key==='Enter')login()">
    <div class="row"><button class="primary" style="flex:1" onclick="login()">Login</button></div>
  </div>
</div>

<div id="app" class="hidden">
<header><div class="logo"></div><h1>Device Gateway — Owner Panel</h1></header>
<div class="wrap">

  <div class="card"><div class="stats" id="stats"></div></div>

  <h2>Devices</h2>
  <div class="grid" id="devices"></div>

  <div id="detail" class="card hidden" style="margin-top:14px">
    <div id="detailBody"></div>
  </div>

  <h2>Live SMS</h2>
  <div class="card">
    <div class="row" style="margin:0 0 10px">
      <select id="liveDev" onchange="refreshLive()"><option value="">Sab devices</option></select>
      <span class="sub">har 2 second me auto refresh</span>
    </div>
    <div style="overflow:auto">
    <table>
      <thead><tr><th>Time</th><th>Device</th><th>From</th><th>Message</th><th>OTP</th></tr></thead>
      <tbody id="liveRows"></tbody>
    </table>
    </div>
  </div>

  <h2>SMS bhejo (apne phone se)</h2>
  <div class="card">
    <div class="row" style="margin-top:0">
      <select id="sendDev" style="flex:1;min-width:200px"></select>
      <input id="sendTo" placeholder="Number (+91...)" style="flex:1;min-width:200px">
    </div>
    <div class="row"><textarea id="sendMsg" rows="3" placeholder="Message" style="flex:1"></textarea></div>
    <div class="row"><button class="primary" onclick="sendSms()">Send SMS</button></div>
  </div>

  <h2>API endpoints (copy karne ke liye)</h2>
  <div class="card">
    <div class="row" style="margin:0 0 10px"><button onclick="copyEndpoints()">Copy all</button></div>
    <pre id="endpoints"></pre>
  </div>

</div>
</div>
<div class="toast" id="toast"></div>

<script>
let PW = sessionStorage.getItem('dg_pw') || '';
let started = false, selected = null, devCache = [], optsKey = '';
const $ = id => document.getElementById(id);

function toast(m, ok=true){
  const t=$('toast'); t.textContent=m; t.style.borderColor = ok ? '#36d399' : '#ff5d5d';
  t.style.display='block'; clearTimeout(t._h); t._h=setTimeout(()=>t.style.display='none', 2800);
}
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function api(path, opts={}){
  opts.headers = Object.assign({'Content-Type':'application/json','X-Owner-Password':PW}, opts.headers||{});
  const r = await fetch(path, opts);
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.error || 'request failed');
  return j;
}

async function login(){
  PW = $('pw').value;
  try{
    await api('/owner/login', {method:'POST', body: JSON.stringify({password: PW})});
    sessionStorage.setItem('dg_pw', PW); enter();
  }catch(e){ toast('Galat password', false); }
}

function enter(){
  $('login').classList.add('hidden'); $('app').classList.remove('hidden');
  if(started) return; started = true;
  $('endpoints').textContent = endpointsText();
  refreshDevices(); refreshLive();
  setInterval(refreshDevices, 2000);
  setInterval(refreshLive, 2000);
}

async function refreshDevices(){
  try{
    devCache = await api('/api/devices');
    $('stats').innerHTML = [
      ['Devices', devCache.length],
      ['Online', devCache.filter(d=>d.online).length],
      ['Active', devCache.filter(d=>d.status==='active').length],
      ['Pending', devCache.filter(d=>d.status==='pending').length]
    ].map(([k,v])=>`<div class="stat"><b>${v}</b><span>${k}</span></div>`).join('');

    $('devices').innerHTML = devCache.map(d => `
      <div class="card dev ${selected===d.device_id?'sel':''}" onclick="selectDevice('${esc(d.device_id)}')">
        <div><span class="dot ${d.online?'on':''}"></span><b>${esc(d.name)}</b>
             <span class="badge ${esc(d.status)}">${esc(d.status)}</span></div>
        <div class="sub">📱 ${esc(d.phone_number || 'number nahi mila')}</div>
        <div class="sub">ID: ${esc(d.device_id)}</div>
        <div class="sub">Live page: /${esc(d.slug)} · 🔋 ${esc(d.battery ?? '--')}%</div>
      </div>`).join('') || '<div class="sub">Abhi koi device nahi. APK install hote hi yaha aayega.</div>';

    const active = devCache.filter(d => d.status === 'active');
    const opts = active.map(d => `<option value="${esc(d.device_id)}">${esc(d.name)} (${esc(d.phone_number || d.device_id)})</option>`).join('');
    if(opts !== optsKey){
      optsKey = opts;
      const cur = $('liveDev').value;
      $('sendDev').innerHTML = opts || '<option value="">Koi active device nahi</option>';
      $('liveDev').innerHTML = '<option value="">Sab devices</option>' + opts;
      $('liveDev').value = cur;
    }
  }catch(e){}
}

function selectDevice(id){
  selected = id;
  const d = devCache.find(x => x.device_id === id);
  if(!d) return;
  $('detail').classList.remove('hidden');
  $('detailBody').innerHTML = `
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
      <b style="font-size:18px">${esc(d.name)}</b><span class="badge ${esc(d.status)}">${esc(d.status)}</span>
    </div>
    <div class="sub">📱 ${esc(d.phone_number || '-')} · ID ${esc(d.device_id)} · model ${esc(d.model || '-')}</div>
    <div class="row">
      ${d.status !== 'active' ? `<button class="primary" onclick="act('approve')">Approve</button>` : ''}
      ${d.status !== 'blocked' ? `<button onclick="act('block')">Block</button>` : ''}
      <button class="danger" onclick="act('delete')">Delete</button>
    </div>
    <div class="row">
      <input id="slugIn" value="${esc(d.slug)}" placeholder="slug (e.g. device1vanshx)">
      <button onclick="setSlug()">Slug save</button>
      <a href="/${esc(d.slug)}" target="_blank"><button>Live OTP page kholo</button></a>
    </div>`;
  refreshDevices();
}

async function act(action){
  if(!selected) return;
  if(action === 'delete' && !confirm('Is device ko delete karna hai?')) return;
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
    toast('Slug save ho gaya: /' + slug);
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
        <td class="sub">${new Date(m.ts*1000).toLocaleTimeString()}</td>
        <td>${esc(m.device_name)}</td>
        <td>${esc(m.from)}</td>
        <td>${esc(m.body)}</td>
        <td class="otp">${esc(m.otp || '')}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="sub">Abhi koi SMS nahi.</td></tr>';
  }catch(e){}
}

async function sendSms(){
  const device_id = $('sendDev').value, to = $('sendTo').value.trim(), message = $('sendMsg').value.trim();
  if(!device_id || !to || !message){ toast('Device, number aur message bharo', false); return; }
  try{
    const r = await api('/api/send', {method:'POST', body: JSON.stringify({device_id, to, message})});
    toast('Queue ho gaya, device ka wait...');
    for(let i=0;i<20;i++){
      await new Promise(s => setTimeout(s, 1000));
      const c = await api('/api/command/' + r.command_id);
      if(c.status === 'done'){ toast('Sent ✅ successfully'); $('sendMsg').value=''; return; }
      if(c.status === 'failed'){ toast('Fail: ' + ((c.result && c.result.error) || ''), false); return; }
    }
    toast('Device ne abhi reply nahi kiya', false);
  }catch(e){ toast(e.message, false); }
}

function endpointsText(){
  const b = location.origin;
  return `BASE URL: ${b}

== DEVICE (APK) ==
POST ${b}/device/register     {device_id, token, phone_number, name, model}
POST ${b}/device/heartbeat    {device_id, token, battery, phone_number}
POST ${b}/device/sms          {device_id, token, from, body}
GET  ${b}/device/poll?device_id=...&token=...
POST ${b}/device/result       {device_id, token, command_id, ok, error}

== OWNER (header: X-Owner-Password) ==
POST ${b}/owner/login         {password}
GET  ${b}/api/devices
POST ${b}/api/devices/<id>/approve | block | slug | delete
GET  ${b}/api/live            (sab devices ka live SMS)
GET  ${b}/api/devices/<id>/messages?since=0
POST ${b}/api/send            {device_id, to, message}
GET  ${b}/api/command/<command_id>

== LIVE OTP PAGE ==
${b}/<slug>                   example: ${b}/device1vanshx
GET  ${b}/health              (keep-alive ping)`;
}

function copyEndpoints(){
  navigator.clipboard.writeText($('endpoints').textContent)
    .then(()=>toast('Copy ho gaya'))
    .catch(()=>toast('Copy nahi hua, manually select karo', false));
}

if(PW){
  api('/owner/login', {method:'POST', body: JSON.stringify({password: PW})})
    .then(enter).catch(()=>sessionStorage.removeItem('dg_pw'));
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
