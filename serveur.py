a"""SHADOW PASS - Flask + PostgreSQL (SQLite en secours local) + Telegram."""
import hashlib, hmac, json, os, re, secrets, threading, time
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps

import requests
from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_APP_DIR = os.path.join(BASE_DIR, "web-app")
os.makedirs(WEB_APP_DIR, exist_ok=True)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_PG = DATABASE_URL.startswith("postgres")
if USE_PG:
    import psycopg2, psycopg2.extras
else:
    import sqlite3
DB_PATH = os.path.join(os.environ.get("DATA_DIR", BASE_DIR), "shadow_pass.db")

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID", "8887641063").strip()
NATCASH_NUMBER = os.environ.get("NATCASH_NUMBER", "Non configuré").strip()
TELEGRAM_CONTACT = os.environ.get("TELEGRAM_CONTACT", "Kaizen_sensi").lstrip("@").strip()
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
SECRET_KEY = os.environ.get("SECRET_KEY", "")
if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)
    print("ATTENTION: SECRET_KEY absent -> les clients seront déconnectés à chaque redémarrage.")
BOT_USERNAME = ""

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

STATUSES = ("pending", "to_verify", "approved", "rejected", "delivered")
SETTING_KEYS = ("install_link", "video_link", "instructions", "vip_link", "announcement")
TABLES = ["users", "products", "durations", "prices", "orders", "license_keys", "notifications",
          "reviews", "gifts", "gift_claims", "settings"]


# ------------------------------------------------------------------ base de données
def connect():
    if USE_PG:
        return psycopg2.connect(DATABASE_URL)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


class Tx:
    def __init__(self, conn):
        self.conn = conn
        self.cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) if USE_PG else conn.cursor()

    def run(self, sql, params=()):
        self.cur.execute(sql.replace("?", "%s") if USE_PG else sql, params)
        return [dict(r) for r in self.cur.fetchall()] if self.cur.description else []

    def one(self, sql, params=()):
        r = self.run(sql, params)
        return r[0] if r else None


@contextmanager
def tx():
    conn = connect()
    t = Tx(conn)
    try:
        yield t
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def q(sql, params=()):
    with tx() as t:
        return t.run(sql, params)


def q1(sql, params=()):
    r = q(sql, params)
    return r[0] if r else None


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def init_db():
    ID = "SERIAL PRIMARY KEY" if USE_PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    stmts = [
        f"CREATE TABLE IF NOT EXISTS users (id {ID}, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, tg_chat_id TEXT DEFAULT '', link_code TEXT DEFAULT '', created_at TEXT NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS sessions (id {ID}, user_id INTEGER NOT NULL, token_hash TEXT UNIQUE NOT NULL, device_fp TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS products (slug TEXT PRIMARY KEY, name TEXT NOT NULL, device TEXT NOT NULL, description TEXT NOT NULL, compat TEXT NOT NULL, vip INTEGER NOT NULL DEFAULT 0, sort INTEGER NOT NULL DEFAULT 0)",
        f"CREATE TABLE IF NOT EXISTS durations (id {ID}, label TEXT NOT NULL, days INTEGER NOT NULL DEFAULT 0, sort INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS prices (product_slug TEXT NOT NULL, duration_id INTEGER NOT NULL, price_htg INTEGER NOT NULL, PRIMARY KEY (product_slug, duration_id))",
        f"CREATE TABLE IF NOT EXISTS orders (id {ID}, order_code TEXT UNIQUE NOT NULL, user_id INTEGER NOT NULL, username TEXT NOT NULL, product_slug TEXT NOT NULL, product_name TEXT NOT NULL, duration_id INTEGER NOT NULL, duration_label TEXT NOT NULL, price_htg INTEGER NOT NULL, promo_code TEXT DEFAULT '', transcode_12 TEXT NOT NULL, proof_file_id TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', reject_reason TEXT DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, delivered_at TEXT DEFAULT '')",
        f"CREATE TABLE IF NOT EXISTS license_keys (id {ID}, product_slug TEXT NOT NULL, duration_id INTEGER NOT NULL, key_value TEXT UNIQUE NOT NULL, status TEXT NOT NULL DEFAULT 'available', order_code TEXT DEFAULT '', assigned_at TEXT DEFAULT '', created_at TEXT NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS notifications (id {ID}, user_id INTEGER NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, is_read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS reviews (id {ID}, user_id INTEGER NOT NULL, order_code TEXT UNIQUE NOT NULL, author_name TEXT NOT NULL, rating INTEGER NOT NULL, comment TEXT NOT NULL, created_at TEXT NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS gifts (id {ID}, title TEXT NOT NULL, description TEXT DEFAULT '', code TEXT DEFAULT '', discount_pct INTEGER NOT NULL DEFAULT 0, starts_at TEXT DEFAULT '', ends_at TEXT DEFAULT '', max_uses INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)",
        f"CREATE TABLE IF NOT EXISTS gift_claims (id {ID}, gift_id INTEGER NOT NULL, user_id INTEGER NOT NULL, claimed_at TEXT NOT NULL, used_order TEXT DEFAULT '', UNIQUE (gift_id, user_id))",
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '')",
    ]
    with tx() as t:
        for s in stmts:
            t.run(s)
        if not t.one("SELECT 1 AS x FROM products LIMIT 1"):
            for i, (slug, name, dev, desc, compat) in enumerate([
                ("android", "PASS ANDROID", "Android", "Clé d'accès VPN pour smartphones Android, pensée pour une connexion plus stable sur Free Fire.", "Android 8 et plus"),
                ("iphone", "PASS IPHONE", "iPhone", "Clé d'accès VPN pour iPhone, pensée pour une connexion plus stable sur Free Fire.", "iOS 14 et plus"),
                ("emulateur", "PASS ÉMULATEUR", "Émulateur", "Clé d'accès VPN pour émulateurs PC, pensée pour une connexion plus stable sur Free Fire.", "Émulateurs PC courants")]):
                t.run("INSERT INTO products (slug, name, device, description, compat, vip, sort) VALUES (?,?,?,?,?,0,?)", (slug, name, dev, desc, compat, i))
            ids = {}
            for i, (label, days) in enumerate([("1 jour", 1), ("7 jours", 7), ("30 jours", 30), ("À vie", 0)]):
                ids[label] = t.one("INSERT INTO durations (label, days, sort) VALUES (?,?,?) RETURNING id", (label, days, i))["id"]
            base = {"android": [100, 250, 450, 1500], "iphone": [120, 300, 500, 1800], "emulateur": [100, 250, 450, 1500]}
            for slug, vals in base.items():  # prix de départ à modifier dans le dashboard
                for (label, did), p in zip(ids.items(), vals):
                    t.run("INSERT INTO prices (product_slug, duration_id, price_htg) VALUES (?,?,?)", (slug, did, p))
        for k in SETTING_KEYS:
            t.run("INSERT INTO settings (key, value) VALUES (?, '') ON CONFLICT DO NOTHING", (k,))
        if ADMIN_USERNAME and ADMIN_PASSWORD:
            h = generate_password_hash(ADMIN_PASSWORD)
            if t.one("SELECT 1 AS x FROM users WHERE username=?", (ADMIN_USERNAME,)):
                t.run("UPDATE users SET password_hash=?, is_admin=1 WHERE username=?", (h, ADMIN_USERNAME))
            else:
                t.run("INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?,?,1,?)", (ADMIN_USERNAME, h, now()))


def get_settings():
    return {r["key"]: r["value"] for r in q("SELECT key, value FROM settings")}


# ------------------------------------------------------------------ authentification
_hits = {}


def too_many(key, n=12, win=600):
    t = time.time()
    hits = [x for x in _hits.get(key, []) if t - x < win] + [t]
    _hits[key] = hits
    return len(hits) > n


def client_ip():
    return (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")


def hash_token(raw):
    return hashlib.sha256(f"{SECRET_KEY}:{raw}".encode()).hexdigest()


def device_fp():
    raw = f"{(request.headers.get('User-Agent') or '').strip()}|{(request.headers.get('X-Device-Id') or '').strip()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    row = q1("""SELECT s.id AS sid, s.device_fp, u.id, u.username, u.is_admin, u.created_at FROM sessions s
                JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?""", (hash_token(auth[7:].strip()),))
    if not row or not hmac.compare_digest(row["device_fp"], device_fp()):
        return None
    q("UPDATE sessions SET last_seen=? WHERE id=?", (now(), row["sid"]))
    return {"id": row["id"], "username": row["username"], "is_admin": bool(row["is_admin"]), "created_at": row["created_at"]}


def auth_required(fn):
    @wraps(fn)
    def w(*a, **k):
        u = current_user()
        if not u:
            return jsonify({"ok": False, "error": "Session expirée. Reconnecte-toi."}), 401
        request.user = u
        return fn(*a, **k)
    return w


def admin_required(fn):
    @wraps(fn)
    @auth_required
    def w(*a, **k):
        if not request.user["is_admin"]:
            return jsonify({"ok": False, "error": "Accès administrateur requis."}), 403
        return fn(*a, **k)
    return w


def make_session(t, user_id):
    raw = secrets.token_urlsafe(32)
    t.run("INSERT INTO sessions (user_id, token_hash, device_fp, created_at, last_seen) VALUES (?,?,?,?,?)",
          (user_id, hash_token(raw), device_fp(), now(), now()))
    return raw


def notify(user_id, title, message):
    q("INSERT INTO notifications (user_id, title, message, is_read, created_at) VALUES (?,?,?,0,?)", (user_id, title, message, now()))
    u = q1("SELECT tg_chat_id FROM users WHERE id=?", (user_id,))
    if u and u["tg_chat_id"]:
        tg_send(u["tg_chat_id"], f"<b>{title}</b>\n{message}")


# ------------------------------------------------------------------ Telegram
def tg(method, data=None, files=None):
    if not BOT_TOKEN:
        return {"ok": False}
    try:
        return requests.post(f"https://api.telegram.org/bot{BOT_TOKEN}/{method}", data=data, files=files, timeout=25).json()
    except Exception as e:
        return {"ok": False, "description": str(e)}


def tg_send(chat, text, markup=None):
    d = {"chat_id": chat, "text": text, "parse_mode": "HTML"}
    if markup:
        d["reply_markup"] = json.dumps(markup)
    return tg("sendMessage", d)


def say_admin(text):
    if ADMIN_CHAT_ID:
        tg_send(ADMIN_CHAT_ID, text)


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send_to_admin_order(o, proof_bytes, dup):
    caption = (f"💎 <b>SHADOW PASS — NOUVELLE COMMANDE</b>\n\n🧾 Code : <code>{o['order_code']}</code>\n"
               f"👤 Client : <code>{esc(o['username'])}</code> (ID {o['user_id']})\n📦 {esc(o['product_name'])} · {esc(o['duration_label'])}\n"
               f"💰 {o['price_htg']} HTG" + (f" (promo {esc(o['promo_code'])})" if o["promo_code"] else "") +
               f"\n🔢 Transcode : <code>{o['transcode_12']}</code>\n📱 Natcash : <code>{esc(NATCASH_NUMBER)}</code>\n🕒 {o['created_at']} UTC"
               + (f"\n\n⚠️ Ce transcode existe déjà sur la commande {dup}." if dup else "")
               + "\n\nVérifie le paiement dans ton application Natcash avant d'approuver.")
    markup = {"inline_keyboard": [[{"text": "✅ APPROUVER", "callback_data": f"approve:{o['order_code']}"},
                                   {"text": "❌ REFUSER", "callback_data": f"reject:{o['order_code']}"}]]}
    res = tg("sendPhoto", {"chat_id": ADMIN_CHAT_ID, "caption": caption, "parse_mode": "HTML", "reply_markup": json.dumps(markup)},
             {"photo": ("preuve.jpg", proof_bytes)})
    if res.get("ok"):
        return res["result"]["photo"][-1]["file_id"]
    return None


# ------------------------------------------------------------------ logique commandes
def approve_order(code):
    o = q1("UPDATE orders SET status='approved', updated_at=? WHERE order_code=? AND status IN ('pending','to_verify') RETURNING *", (now(), code))
    if not o:
        return None, "Commande introuvable ou déjà traitée."
    notify(o["user_id"], f"✅ Commande {code} approuvée", "Ta clé arrive dans ton espace Commandes. Délai estimé : 2 à 3 heures.")
    return o, deliver_order(code)


def deliver_order(code):
    with tx() as t:
        o = t.one("SELECT * FROM orders WHERE order_code=?", (code,))
        if not o:
            return "Commande introuvable."
        if o["status"] == "delivered":
            return "Déjà livrée."
        if o["status"] != "approved":
            return "La commande n'est pas approuvée."
        k = t.one("""UPDATE license_keys SET status='assigned', order_code=?, assigned_at=? WHERE status='available' AND id=(
                     SELECT id FROM license_keys WHERE product_slug=? AND duration_id=? AND status='available' ORDER BY id LIMIT 1)
                     RETURNING id""", (code, now(), o["product_slug"], o["duration_id"]))
        if not k:
            msg = "Stock de clés vide pour ce produit/cette durée. Ajoute des clés puis tape /livrer " + code
            say_admin(f"⚠️ Commande <code>{code}</code> approuvée, mais {msg}")
            return msg
        t.run("UPDATE orders SET status='delivered', delivered_at=?, updated_at=? WHERE order_code=?", (now(), now(), code))
    notify(o["user_id"], f"🔑 Clé livrée — {code}", "Ta clé d'accès est disponible dans l'onglet Commandes.")
    say_admin(f"📦 Commande <code>{code}</code> livrée automatiquement.")
    return "Livrée."


def reject_order(code, reason=""):
    o = q1("UPDATE orders SET status='rejected', reject_reason=?, updated_at=? WHERE order_code=? AND status IN ('pending','to_verify') RETURNING *",
           (reason, now(), code))
    if o:
        q("UPDATE gift_claims SET used_order='' WHERE used_order=?", (code,))
        notify(o["user_id"], f"❌ Commande {code} refusée", reason or f"Paiement non validé. Contacte @{TELEGRAM_CONTACT} si besoin.")
    return o


_pending_reason = {}


def handle_callback(cb):
    if str(cb.get("from", {}).get("id", "")) != ADMIN_CHAT_ID:
        tg("answerCallbackQuery", {"callback_query_id": cb["id"], "text": "Action réservée à l'administrateur.", "show_alert": True})
        return
    action, _, code = (cb.get("data") or "").partition(":")
    if action == "approve":
        o, res = approve_order(code)
        label = "APPROUVÉE · " + res if o else res
    elif action == "reject":
        o = reject_order(code)
        label = "REFUSÉE" if o else "Commande introuvable ou déjà traitée."
        if o:
            _pending_reason[ADMIN_CHAT_ID] = code
            say_admin(f"Envoie la raison du refus de <code>{code}</code> (ou /skip).")
    else:
        return
    tg("answerCallbackQuery", {"callback_query_id": cb["id"], "text": label[:180]})
    m = cb.get("message", {})
    if o and m:
        tg("editMessageCaption", {"chat_id": m["chat"]["id"], "message_id": m["message_id"], "parse_mode": "HTML",
                                  "caption": (m.get("caption") or "") + f"\n\n📌 STATUT : {esc(label)}"})


def handle_message(m):
    chat = str(m["chat"]["id"])
    text = (m.get("text") or m.get("caption") or "").strip()
    doc = m.get("document")
    if text.startswith("/start"):
        parts = text.split()
        if len(parts) > 1 and parts[1].startswith("L"):
            u = q1("SELECT id FROM users WHERE link_code=? AND link_code<>''", (parts[1],))
            if u:
                q("UPDATE users SET tg_chat_id=?, link_code='' WHERE id=?", (chat, u["id"]))
                tg_send(chat, "✅ Compte Shadow Pass lié. Tu recevras tes notifications ici.")
                return
        tg_send(chat, f"Shadow Pass. Ton ID Telegram : <code>{chat}</code>")
        return
    if chat != ADMIN_CHAT_ID:
        return
    if text.startswith("/restore") and doc:
        try:
            info = tg("getFile", {"file_id": doc["file_id"]})
            raw = requests.get(f"https://api.telegram.org/file/bot{BOT_TOKEN}/{info['result']['file_path']}", timeout=60).content
            n = import_json(json.loads(raw.decode("utf-8")))
            say_admin(f"✅ Restauration terminée ({n} lignes ajoutées, rien n'a été écrasé).")
        except Exception as e:
            say_admin(f"❌ Restauration impossible : {esc(e)}")
    elif text.startswith("/backup"):
        send_backup("Sauvegarde demandée")
    elif text.startswith("/livrer"):
        parts = text.split()
        say_admin(deliver_order(parts[1]) if len(parts) > 1 else "Format : /livrer CODE")
    elif text.startswith("/stats"):
        s = stats()
        say_admin(f"📊 Clients {s['clients']} · Commandes {s['orders']} · En attente {s['pending']} · Livrées {s['delivered']} · CA {s['revenue']} HTG")
    elif text.startswith("/skip"):
        _pending_reason.pop(ADMIN_CHAT_ID, None)
        say_admin("OK.")
    elif ADMIN_CHAT_ID in _pending_reason and text and not text.startswith("/"):
        code = _pending_reason.pop(ADMIN_CHAT_ID)
        o = q1("UPDATE orders SET reject_reason=? WHERE order_code=? AND status='rejected' RETURNING user_id", (text[:300], code))
        if o:
            notify(o["user_id"], f"Raison du refus — {code}", text[:300])
            say_admin("✅ Raison envoyée au client.")


def polling_loop():
    tg("deleteWebhook")
    offset = 0
    while True:
        try:
            data = requests.get(f"https://api.telegram.org/bot{BOT_TOKEN}/getUpdates", params={"timeout": 25, "offset": offset}, timeout=35).json()
            for item in data.get("result", []):
                offset = item["update_id"] + 1
                try:
                    if item.get("callback_query"):
                        handle_callback(item["callback_query"])
                    elif item.get("message"):
                        handle_message(item["message"])
                except Exception as e:
                    print("telegram handler error:", e)
        except Exception:
            time.sleep(4)


# ------------------------------------------------------------------ sauvegarde / restauration
def export_json():
    with tx() as t:
        return {name: t.run(f"SELECT * FROM {name}") for name in TABLES}


def import_json(data):
    total = 0
    with tx() as t:
        for name in TABLES:
            for row in data.get(name, []):
                cols = list(row.keys())
                t.run(f"INSERT INTO {name} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))}) ON CONFLICT DO NOTHING", [row[c] for c in cols])
                total += 1
        if USE_PG:
            for name in ("users", "durations", "orders", "license_keys", "notifications", "reviews", "gifts", "gift_claims"):
                t.run(f"SELECT setval(pg_get_serial_sequence('{name}','id'), COALESCE((SELECT MAX(id) FROM {name}),1))")
    return total


def send_backup(reason="Sauvegarde automatique"):
    if not (BOT_TOKEN and ADMIN_CHAT_ID):
        return
    raw = json.dumps(export_json(), ensure_ascii=False).encode("utf-8")
    caption = f"💾 {reason} · {now()} UTC · privé (réponds /restore pour restaurer)"
    data = {"chat_id": ADMIN_CHAT_ID, "caption": caption}
    files = {"document": ("shadow_pass_bac
