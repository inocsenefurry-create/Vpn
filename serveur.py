import hashlib, hmac, json, os, secrets, sqlite3, threading, time
from datetime import datetime
from functools import wraps

import requests
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_APP_DIR = os.path.join(BASE_DIR, "webapp") if os.path.isdir(os.path.join(BASE_DIR, "webapp")) else os.path.join(BASE_DIR, "web-app")
DB_PATH = os.path.join(BASE_DIR, "vpn_system.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(WEB_APP_DIR, exist_ok=True)

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID", "").strip()
NATCASH_NUMBER = os.environ.get("NATCASH_NUMBER", "Non configuré").strip()
TELEGRAM_CONTACT = os.environ.get("TELEGRAM_CONTACT", "Kaizen_sensi").lstrip("@").strip()
BRAND_NAME = os.environ.get("BRAND_NAME", "KAIZEN VPN").strip()
SECRET_KEY = os.environ.get("SECRET_KEY", "") or secrets.token_hex(32)  # METS SECRET_KEY SUR RENDER !

PLANS = {
    "standard": {"name": "VPN Standard", "price_htg": 400, "badge": "Rapide & Fluide",
                 "features": ["Connexion stable au quotidien", "Idéal pour Free Fire", "Livraison après validation"]},
    "vip_pro": {"name": "VPN VIP Pro", "price_htg": 650, "badge": "Populaire",
                "features": ["Serveurs haute performance", "Ping plus bas", "Support prioritaire"]},
}

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        token_hash TEXT UNIQUE NOT NULL, device_fp TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, order_code TEXT UNIQUE NOT NULL,
        user_id INTEGER NOT NULL, username TEXT NOT NULL, plan_name TEXT NOT NULL, price_htg INTEGER NOT NULL,
        transcode_12 TEXT NOT NULL, screenshot_filename TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
        admin_note TEXT DEFAULT '', telegram_message_id INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, author_name TEXT NOT NULL,
        rating INTEGER NOT NULL, comment TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS store_stats (id INTEGER PRIMARY KEY CHECK (id = 1), likes_count INTEGER NOT NULL DEFAULT 0);
    INSERT OR IGNORE INTO store_stats (id, likes_count) VALUES (1, 0);
    """)
    cols = [r[1] for r in cur.execute("PRAGMA table_info(orders)").fetchall()]
    for c in ("delivery_link", "delivery_video"):
        if c not in cols:
            cur.execute(f"ALTER TABLE orders ADD COLUMN {c} TEXT DEFAULT ''")
    conn.commit()
    conn.close()


def hash_token(raw):
    return hashlib.sha256(f"{SECRET_KEY}:{raw}".encode()).hexdigest()


def device_fp(req):
    raw = f"{(req.headers.get('User-Agent') or '').strip()}|{(req.headers.get('X-Device-Id') or '').strip()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def current_user(req):
    auth = req.headers.get("Authorization", "")
    token = auth.split(" ", 1)[1].strip() if auth.startswith("Bearer ") else (req.cookies.get("vpn_auto_token") or "").strip()
    if not token:
        return None
    conn = get_db()
    row = conn.execute("""SELECT s.id AS sid, s.device_fp, u.id AS uid, u.username FROM sessions s
        JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?""", (hash_token(token),)).fetchone()
    if not row or not hmac.compare_digest(row["device_fp"], device_fp(req)):
        conn.close()
        return None
    conn.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (datetime.utcnow().isoformat(), row["sid"]))
    conn.commit()
    conn.close()
    return {"id": row["uid"], "username": row["username"]}


def auth_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        user = current_user(request)
        if not user:
            return jsonify({"ok": False, "error": "Session expirée. Reconnecte-toi."}), 401
        request.current_user = user
        return fn(*a, **k)
    return wrapper


def new_session(conn, user_id):
    raw = secrets.token_urlsafe(32)
    now = datetime.utcnow().isoformat()
    conn.execute("INSERT INTO sessions (user_id, token_hash, device_fp, created_at, last_seen) VALUES (?,?,?,?,?)",
                 (user_id, hash_token(raw), device_fp(request), now, now))
    return raw


def auth_response(raw, user_id, username):
    resp = jsonify({"ok": True, "token": raw, "user": {"id": user_id, "username": username}})
    resp.set_cookie("vpn_auto_token", raw, httponly=True, samesite="Lax", max_age=60 * 60 * 24 * 60)
    return resp


# ---------------- Telegram ----------------
def tg(method, data=None, files=None):
    if not BOT_TOKEN:
        return {"ok": False}
    try:
        return requests.post(f"https://api.telegram.org/bot{BOT_TOKEN}/{method}", data=data, files=files, timeout=20).json()
    except Exception as exc:
        return {"ok": False, "description": str(exc)}


def notify_admin_order(o):
    if not ADMIN_CHAT_ID:
        return None
    caption = (
        "💎 <b>NOUVELLE COMMANDE VPN</b>\n\n"
        f"🧾 Code : <code>{o['order_code']}</code>\n👤 Client : <code>{o['username']}</code>\n"
        f"📦 Offre : {o['plan_name']} ({o['price_htg']} HTG)\n"
        f"🔢 Transcode : <code>{o['transcode_12']}</code>\n📱 Natcash : <code>{NATCASH_NUMBER}</code>\n"
        f"🕒 {o['created_at']}\n\nChoisis une action :")
    markup = json.dumps({"inline_keyboard": [[
        {"text": "✅ Approuver", "callback_data": f"approve:{o['order_code']}"},
        {"text": "❌ Refuser", "callback_data": f"reject:{o['order_code']}"}]]})
    path = os.path.join(UPLOAD_DIR, o["screenshot_filename"])
    payload = {"chat_id": ADMIN_CHAT_ID, "parse_mode": "HTML", "reply_markup": markup}
    if os.path.exists(path):
        with open(path, "rb") as f:
            res = tg("sendPhoto", {**payload, "caption": caption}, {"photo": f})
    else:
        res = tg("sendMessage", {**payload, "text": caption})
    return res.get("result", {}).get("message_id") if res.get("ok") else None


def set_status(code, status):
    note = ("Commande approuvée ✅ Ton accès arrive bientôt (2 à 3 heures)." if status == "approved"
            else "Commande refusée. Vérifie ton transcode ou ta capture puis réessaie.")
    conn = get_db()
    cur = conn.execute("UPDATE orders SET status=?, admin_note=?, updated_at=? WHERE order_code=?",
                       (status, note, datetime.utcnow().isoformat(), code))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def set_delivery(code, link, video):
    conn = get_db()
    cur = conn.execute("""UPDATE orders SET delivery_link=?, delivery_video=?, status='approved',
        admin_note='Ton accès est prêt ✅', updated_at=? WHERE order_code=?""",
                       (link, video, datetime.utcnow().isoformat(), code))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def handle_callback(cb):
    from_id = str(cb.get("from", {}).get("id", ""))
    if ADMIN_CHAT_ID and from_id != ADMIN_CHAT_ID:
        tg("answerCallbackQuery", {"callback_query_id": cb["id"], "text": "Réservé à l'admin.", "show_alert": True})
        return
    action, _, code = (cb.get("data") or "").partition(":")
    if action not in ("approve", "reject"):
        return
    ok = set_status(code, "approved" if action == "approve" else "rejected")
    label = "APPROUVÉE" if action == "approve" else "REFUSÉE"
    tg("answerCallbackQuery", {"callback_query_id": cb["id"], "text": f"{code} : {label}" if ok else "Commande introuvable"})
    msg = cb.get("message", {})
    if ok and msg:
        base = msg.get("caption") or msg.get("text") or ""
        method, key = ("editMessageCaption", "caption") if msg.get("caption") is not None else ("editMessageText", "text")
        tg(method, {"chat_id": msg["chat"]["id"], "message_id": msg["message_id"], "parse_mode": "HTML",
                    key: base + f"\n\n📌 <b>STATUT :</b> {label}"})
        if action == "approve":
            tg("sendMessage", {"chat_id": ADMIN_CHAT_ID, "parse_mode": "HTML",
                "text": f"Quand le client t'a écrit, envoie son accès :\n<code>/livrer {code} LIEN_VPN LIEN_VIDEO</code>\n(la vidéo est optionnelle)"})


def handle_message(m):
    if ADMIN_CHAT_ID and str(m.get("from", {}).get("id", "")) != ADMIN_CHAT_ID:
        return
    text = (m.get("text") or "").strip()
    chat = m["chat"]["id"]
    if text.startswith("/start"):
        tg("sendMessage", {"chat_id": chat, "text": f"Ton ID Telegram : {chat}"})
    elif text.startswith("/livrer"):
        parts = text.split()
        if len(parts) < 3:
            tg("sendMessage", {"chat_id": chat, "text": "Format : /livrer CODE LIEN_VPN [LIEN_VIDEO]"})
            return
        ok = set_delivery(parts[1], parts[2], parts[3] if len(parts) > 3 else "")
        tg("sendMessage", {"chat_id": chat, "text": "✅ Accès envoyé sur le compte du client." if ok else "❌ Code introuvable."})


def polling_loop():
    tg("deleteWebhook")
    offset = 0
    while True:
        try:
            data = requests.get(f"https://api.telegram.org/bot{BOT_TOKEN}/getUpdates",
                                params={"timeout": 25, "offset": offset}, timeout=35).json()
            for item in data.get("result", []):
                offset = item["update_id"] + 1
                if item.get("callback_query"):
                    handle_callback(item["callback_query"])
                elif item.get("message"):
                    handle_message(item["message"])
        except Exception:
            time.sleep(4)


# ---------------- Routes ----------------
@app.route("/api/config")
def get_config():
    plans = [{"id": k, **v} for k, v in PLANS.items()]
    return jsonify({"ok": True, "brand_name": BRAND_NAME, "telegram_username": TELEGRAM_CONTACT,
                    "telegram_url": f"https://t.me/{TELEGRAM_CONTACT}", "natcash_number": NATCASH_NUMBER, "plans": plans})


@app.route("/api/auth/register", methods=["POST"])
def register():
    p = request.get_json(silent=True) or {}
    username, password = (p.get("username") or "").strip(), (p.get("password") or "").strip()
    if not 3 <= len(username) <= 32:
        return jsonify({"ok": False, "error": "Le nom doit avoir 3 à 32 caractères."}), 400
    if len(password) < 4:
        return jsonify({"ok": False, "error": "Mot de passe : 4 caractères minimum."}), 400
    conn = get_db()
    try:
        cur = conn.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                           (username, generate_password_hash(password), datetime.utcnow().isoformat()))
        uid = cur.lastrowid
        raw = new_session(conn, uid)
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"ok": False, "error": "Ce nom existe déjà."}), 409
    conn.close()
    return auth_response(raw, uid, username)


@app.route("/api/auth/login", methods=["POST"])
def login():
    p = request.get_json(silent=True) or {}
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", ((p.get("username") or "").strip(),)).fetchone()
    if not user or not check_password_hash(user["password_hash"], (p.get("password") or "").strip()):
        conn.close()
        return jsonify({"ok": False, "error": "Nom ou mot de passe incorrect."}), 401
    raw = new_session(conn, user["id"])
    conn.commit()
    conn.close()
    return auth_response(raw, user["id"], user["username"])


@app.route("/api/auth/me")
def auth_me():
    user = current_user(request)
    return jsonify({"ok": bool(user), "authenticated": bool(user), "user": user})


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    auth = request.headers.get("Authorization", "")
    token = auth.split(" ", 1)[1].strip() if auth.startswith("Bearer ") else (request.cookies.get("vpn_auto_token") or "")
    if token:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(token),))
        conn.commit()
        conn.close()
    resp = jsonify({"ok": True})
    resp.delete_cookie("vpn_auto_token")
    return resp


@app.route("/api/orders", methods=["GET"])
@auth_required
def list_orders():
    conn = get_db()
    rows = conn.execute("""SELECT order_code, plan_name, price_htg, status, admin_note, delivery_link, delivery_video,
        created_at FROM orders WHERE user_id = ? ORDER BY id DESC""", (request.current_user["id"],)).fetchall()
    conn.close()
    orders = [dict(r) for r in rows]
    return jsonify({"ok": True, "orders": orders, "summary": {
        "total_orders": len(orders),
        "approved_htg": sum(o["price_htg"] for o in orders if o["status"] == "approved"),
        "submitted_htg": sum(o["price_htg"] for o in orders if o["status"] != "rejected")}})


@app.route("/api/orders", methods=["POST"])
@auth_required
def create_order():
    user = request.current_user
    plan_id = (request.form.get("plan_id") or "").strip()
    transcode = (request.form.get("transcode_12") or "").strip()
    shot = request.files.get("screenshot")
    if plan_id not in PLANS:
        return jsonify({"ok": False, "error": "Choisis une offre."}), 400
    if not (len(transcode) == 12 and transcode.isdigit()):
        return jsonify({"ok": False, "error": "Le transcode doit avoir exactement 12 chiffres."}), 400
    if not shot or not shot.filename:
        return jsonify({"ok": False, "error": "La capture d'écran est obligatoire."}), 400
    ext = os.path.splitext(shot.filename)[1].lower()
    ext = ext if ext in (".png", ".jpg", ".jpeg", ".webp") else ".jpg"
    code = f"VPN-{secrets.token_hex(3).upper()}"
    filename = f"{code}_{secrets.token_hex(4)}{ext}"
    shot.save(os.path.join(UPLOAD_DIR, filename))
    plan = PLANS[plan_id]
    now = datetime.utcnow().isoformat()
    conn = get_db()
    cur = conn.execute("""INSERT INTO orders (order_code, user_id, username, plan_name, price_htg, transcode_12,
        screenshot_filename, status, admin_note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,'pending',?,?,?)""",
                       (code, user["id"], user["username"], plan["name"], plan["price_htg"], transcode, filename,
                        "En attente de validation.", now, now))
    row = dict(conn.execute("SELECT * FROM orders WHERE id = ?", (cur.lastrowid,)).fetchone())
    conn.commit()
    msg_id = notify_admin_order(row)
    if msg_id:
        conn.execute("UPDATE orders SET telegram_message_id=? WHERE id=?", (msg_id, cur.lastrowid))
        conn.commit()
    conn.close()
    return jsonify({"ok": True, "order_code": code})


@app.route("/api/reviews", methods=["GET"])
def get_reviews():
    conn = get_db()
    rows = conn.execute("SELECT author_name, rating, comment, created_at FROM reviews ORDER BY id DESC LIMIT 30").fetchall()
    agg = conn.execute("SELECT COUNT(*) c, COALESCE(AVG(rating),0) a FROM reviews").fetchone()
    likes = conn.execute("SELECT likes_count FROM store_stats WHERE id=1").fetchone()[0]
    conn.close()
    return jsonify({"ok": True, "reviews": [dict(r) for r in rows], "total": agg["c"], "avg": round(agg["a"], 1), "likes": likes})


@app.route("/api/reviews", methods=["POST"])
def post_review():
    p = request.get_json(silent=True) or {}
    user = current_user(request)
    author = (p.get("author") or "").strip()[:32] or (user["username"] if user else "Client")
    comment = (p.get("comment") or "").strip()[:280]
    try:
        rating = int(p.get("rating"))
    except (TypeError, ValueError):
        rating = 0
    if not comment or not 1 <= rating <= 5:
        return jsonify({"ok": False, "error": "Note (1-5) et commentaire obligatoires."}), 400
    conn = get_db()
    conn.execute("INSERT INTO reviews (author_name, rating, comment, created_at) VALUES (?,?,?,?)",
                 (author, rating, comment, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/like", methods=["POST"])
def like():
    conn = get_db()
    conn.execute("UPDATE store_stats SET likes_count = likes_count + 1 WHERE id = 1")
    conn.commit()
    n = conn.execute("SELECT likes_count FROM store_stats WHERE id=1").fetchone()[0]
    conn.close()
    return jsonify({"ok": True, "likes": n})


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def static_files(path):
    if path.startswith("api/"):
        return jsonify({"ok": False, "error": "Route introuvable."}), 404
    if path and os.path.isfile(os.path.join(WEB_APP_DIR, path)):
        return send_from_directory(WEB_APP_DIR, path)
    return send_from_directory(WEB_APP_DIR, "index.html")


@app.errorhandler(413)
def too_big(_):
    return jsonify({"ok": False, "error": "Image trop lourde (8 Mo max)."}), 413


init_db()
if BOT_TOKEN:
    threading.Thread(target=polling_loop, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
