import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from functools import wraps

import requests
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Détecte automatiquement web-app ou webapp selon ce qui existe sur GitHub
if os.path.isdir(os.path.join(BASE_DIR, "web-app")):
    WEB_APP_DIR = os.path.join(BASE_DIR, "web-app")
elif os.path.isdir(os.path.join(BASE_DIR, "webapp")):
    WEB_APP_DIR = os.path.join(BASE_DIR, "webapp")
else:
    WEB_APP_DIR = os.path.join(BASE_DIR, "web-app")

DB_PATH = os.path.join(BASE_DIR, "vpn_system.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(WEB_APP_DIR, exist_ok=True)

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
ADMIN_CHAT_ID = os.environ.get("ADMIN_CHAT_ID", "").strip()
NATCASH_NUMBER = os.environ.get("NATCASH_NUMBER", "Non configuré").strip()
TELEGRAM_CONTACT = os.environ.get("TELEGRAM_CONTACT", "Kaizen_sensi").lstrip("@").strip()
SECRET_KEY = os.environ.get("SECRET_KEY", "") or secrets.token_hex(32)

app = Flask(__name__, static_folder=WEB_APP_DIR, static_url_path="")


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            device_fp TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT UNIQUE NOT NULL,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            plan_name TEXT NOT NULL,
            price_htg INTEGER NOT NULL,
            transcode_12 TEXT NOT NULL,
            screenshot_filename TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            admin_note TEXT DEFAULT '',
            telegram_message_id INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author_name TEXT NOT NULL,
            rating INTEGER NOT NULL,
            comment TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS store_stats (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            likes_count INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    cur.execute("INSERT OR IGNORE INTO store_stats (id, likes_count) VALUES (1, 0)")
    conn.commit()
    conn.close()


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(f"{SECRET_KEY}:{raw_token}".encode("utf-8")).hexdigest()


def compute_device_fp(req) -> str:
    ua = (req.headers.get("User-Agent") or "").strip()
    custom_dev = (req.headers.get("X-Device-Id") or "").strip()
    raw = f"{ua}|{custom_dev}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def current_user(req):
    auth = req.headers.get("Authorization", "")
    token = ""
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
    if not token:
        token = (req.cookies.get("vpn_auto_token") or "").strip()
    if not token:
        return None

    t_hash = hash_token(token)
    dev_fp = compute_device_fp(req)
    conn = get_db()
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.device_fp, u.id AS user_id, u.username, u.created_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (t_hash,),
    ).fetchone()

    if not row:
        conn.close()
        return None

    if row["device_fp"] and not hmac.compare_digest(row["device_fp"], dev_fp):
        conn.close()
        return None

    now = datetime.utcnow().isoformat()
    conn.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, row["session_id"]))
    conn.commit()
    conn.close()
    return {"id": row["user_id"], "username": row["username"], "created_at": row["created_at"]}


def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user(request)
        if not user:
            return jsonify({"ok": False, "error": "Session expirée ou appareil différent. Reconnecte-toi."}), 401
        request.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def telegram_api(method: str, data=None, files=None):
    if not BOT_TOKEN:
        return {"ok": False, "description": "BOT_TOKEN manquant sur Render"}
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    try:
        resp = requests.post(url, data=data, files=files, timeout=20)
        return resp.json()
    except Exception as exc:
        return {"ok": False, "description": str(exc)}


def notify_admin_order(order_row):
    if not ADMIN_CHAT_ID:
        return None

    caption = (
        "💎 <b>NOUVELLE COMMANDE VPN</b>\n\n"
        f"🧾 <b>Code :</b> <code>{order_row['order_code']}</code>\n"
        f"👤 <b>Client :</b> <code>{order_row['username']}</code>\n"
        f"📦 <b>Offre :</b> {order_row['plan_name']} ({order_row['price_htg']} HTG)\n"
        f"🔢 <b>Transcode (12 chiffres) :</b> <code>{order_row['transcode_12']}</code>\n"
        f"📱 <b>Natcash cible :</b> <code>{NATCASH_NUMBER}</code>\n"
        f"🕒 <b>Heure :</b> {order_row['created_at']}\n\n"
        "Choisis une action :"
    )

    reply_markup = json.dumps(
        {
            "inline_keyboard": [
                [
                    {
                        "text": "✅ Approuver (Livraison 2h-3h)",
                        "callback_data": f"approve:{order_row['order_code']}",
                    },
                    {
                        "text": "❌ Refuser",
                        "callback_data": f"reject:{order_row['order_code']}",
                    },
                ]
            ]
        }
    )

    img_path = os.path.join(UPLOAD_DIR, order_row["screenshot_filename"])
    if os.path.exists(img_path):
        with open(img_path, "rb") as img_file:
            res = telegram_api(
                "sendPhoto",
                data={
                    "chat_id": ADMIN_CHAT_ID,
                    "caption": caption,
                    "parse_mode": "HTML",
                    "reply_markup": reply_markup,
                },
                files={"photo": img_file},
            )
    else:
        res = telegram_api(
            "sendMessage",
            data={
                "chat_id": ADMIN_CHAT_ID,
                "text": caption,
                "parse_mode": "HTML",
                "reply_markup": reply_markup,
            },
        )

    if res.get("ok") and res.get("result"):
        return res["result"].get("message_id")
    return None


def update_order_status(order_code: str, new_status: str):
    conn = get_db()
    order = conn.execute("SELECT * FROM orders WHERE order_code = ?", (order_code,)).fetchone()
    if not order:
        conn.close()
        return None

    note = (
        "Commande approuvée. Ton accès sera livré dans 2 à 3 heures."
        if new_status == "approved"
        else "Commande refusée. Vérifie ton transcode ou ta capture d'écran puis réessaie."
    )
    now = datetime.utcnow().isoformat()
    conn.execute(
        "UPDATE orders SET status = ?, admin_note = ?, updated_at = ? WHERE order_code = ?",
        (new_status, note, now, order_code),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM orders WHERE order_code = ?", (order_code,)).fetchone()
    conn.close()
    return dict(updated)


def telegram_polling_loop():
    if not BOT_TOKEN:
        return
    offset = 0
    while True:
        try:
            url = f"https://api.telegram.org/bot{BOT_TOKEN}/getUpdates"
            resp = requests.get(url, params={"timeout": 25, "offset": offset}, timeout=35)
            data = resp.json()
            if data.get("ok"):
                for item in data.get("result", []):
                    offset = item["update_id"] + 1
                    cb = item.get("callback_query")
                    if not cb:
                        continue
                    cb_id = cb.get("id")
                    from_id = str(cb.get("from", {}).get("id", ""))
                    cb_data = cb.get("data", "")

                    if ADMIN_CHAT_ID and from_id != ADMIN_CHAT_ID:
                        telegram_api(
                            "answerCallbackQuery",
                            data={
                                "callback_query_id": cb_id,
                                "text": "Action réservée à l'admin.",
                                "show_alert": True,
                            },
                        )
                        continue

                    if ":" in cb_data:
                        action, code = cb_data.split(":", 1)
                        if action in ("approve", "reject"):
                            new_st = "approved" if action == "approve" else "rejected"
                            updated = update_order_status(code, new_st)
                            label = "APPROUVÉE (2h-3h)" if new_st == "approved" else "REFUSÉE"
                            telegram_api(
                                "answerCallbackQuery",
                                data={"callback_query_id": cb_id, "text": f"Commande {code} : {label}"},
                            )
                            msg = cb.get("message", {})
                            chat_id = msg.get("chat", {}).get("id")
                            msg_id = msg.get("message_id")
                            if chat_id and msg_id and updated:
                                old_caption = msg.get("caption") or msg.get("text") or ""
                                status_line = f"\n\n📌 <b>STATUT :</b> {label}"
                                if msg.get("caption") is not None:
                                    telegram_api(
                                        "editMessageCaption",
                                        data={
                                            "chat_id": chat_id,
                                            "message_id": msg_id,
                                            "caption": old_caption + status_line,
                                            "parse_mode": "HTML",
                                        },
                                    )
                                else:
                                    telegram_api(
                                        "editMessageText",
                                        data={
                                            "chat_id": chat_id,
                                            "message_id": msg_id,
                                            "text": old_caption + status_line,
                                            "parse_mode": "HTML",
                                        },
                                    )
        except Exception:
            time.sleep(4)


@app.route("/")
def serve_index():
    return send_from_directory(WEB_APP_DIR, "index.html")


@app.route("/<path:filename>")
def serve_static_files(filename):
    full_path = os.path.join(WEB_APP_DIR, filename)
    if os.path.isfile(full_path):
        return send_from_directory(WEB_APP_DIR, filename)
    return send_from_directory(WEB_APP_DIR, "index.html")


@app.route("/api/config", methods=["GET"])
def get_config():
    return jsonify(
        {
            "ok": True,
            "brand_name": "GOGETA & GOHAN VPN",
            "duo_label": "Gogeta × Son Gohan Aura",
            "telegram_username": TELEGRAM_CONTACT,
            "telegram_url": f"https://t.me/{TELEGRAM_CONTACT}",
            "natcash_number": NATCASH_NUMBER,
            "telegram_ready": bool(BOT_TOKEN and ADMIN_CHAT_ID),
            "plans": [
                {
                    "id": "standard",
                    "name": "VPN Standard",
                    "price_htg": 250,
                    "badge": "Rapide & Fluide",
                    "features": [
                        "Connexion stable au quotidien",
                        "Activation après validation Natcash",
                        "Suivi de commande en temps réel",
                    ],
                },
                {
                    "id": "vip_pro",
                    "name": "VPN VIP Pro",
                    "price_htg": 500,
                    "badge": "Priorité & Haute Vitesse",
                    "features": [
                        "Serveurs optimisés haute performance",
                        "Priorité sur le traitement des commandes",
                        "Support direct & historique complet",
                    ],
                },
            ],
        }
    )


@app.route("/api/auth/register", methods=["POST"])
def register():
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = (payload.get("password") or "").strip()

    if len(username) < 3 or len(username) > 32:
        return jsonify({"ok": False, "error": "Le nom doit contenir entre 3 et 32 caractères."}), 400
    if len(password) < 4:
        return jsonify({"ok": False, "error": "Le mot de passe doit contenir au moins 4 caractères."}), 400

    pw_hash = generate_password_hash(password)
    now = datetime.utcnow().isoformat()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (username, pw_hash, now),
        )
        user_id = cur.lastrowid
        raw_token = secrets.token_urlsafe(32)
        t_hash = hash_token(raw_token)
        dev_fp = compute_device_fp(request)
        cur.execute(
            "INSERT INTO sessions (user_id, token_hash, device_fp, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
            (user_id, t_hash, dev_fp, now, now),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"ok": False, "error": "Ce nom d'utilisateur existe déjà."}), 409
    conn.close()

    resp = jsonify({"ok": True, "token": raw_token, "user": {"id": user_id, "username": username}})
    resp.set_cookie("vpn_auto_token", raw_token, httponly=True, samesite="Lax", max_age=60 * 60 * 24 * 60)
    return resp


@app.route("/api/auth/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = (payload.get("password") or "").strip()

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        conn.close()
        return jsonify({"ok": False, "error": "Nom ou mot de passe incorrect."}), 401

    now = datetime.utcnow().isoformat()
    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    dev_fp = compute_device_fp(request)
    conn.execute(
        "INSERT INTO sessions (user_id, token_hash, device_fp, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
        (user["id"], t_hash, dev_fp, now, now),
    )
    conn.commit()
    conn.close()

    resp = jsonify({"ok": True, "token": raw_token, "user": {"id": user["id"], "username": user["username"]}})
    resp.set_cookie("vpn_auto_token", raw_token, httponly=True, samesite="Lax", max_age=60 * 60 * 24 * 60)
    return resp


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    user = current_user(request)
    if not user:
        return jsonify({"ok": False, "authenticated": False}), 200
    return jsonify({"ok": True, "authenticated": True, "user": user}), 200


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
    user = request.current_user
    conn = get_db()
    rows = conn.execute(
        "SELECT id, order_code, plan_name, price_htg, transcode_12, status, admin_note, created_at, updated_at FROM orders WHERE user_id = ? ORDER BY id DESC",
        (user["id"],),
    ).fetchall()
    conn.close()

    orders = [dict(r) for r in rows]
    total_spent_approved = sum(o["price_htg"] for o in orders if o["status"] == "approved")
    total_submitted = sum(o["price_htg"] for o in orders if o["status"] != "rejected")
    return jsonify(
        {
            "ok": True,
            "orders": orders,
            "summary": {
                "total_orders": len(orders),
                "total_spent_approved_htg": total_spent_approved,
                "total_submitted_htg": total_submitted,
            },
        }
    )


@app.route("/api/orders", methods=["POST"])
@auth_required
def create_order():
    user = request.current_user
    plan_id = (request.form.get("plan_id") or "").strip()
    transcode_12 = (request.form.get("transcode_12") or "").strip()
    screenshot = request.files.get("screenshot")

    plans_map = {
        "standard": ("VPN Standard", 250),
        "vip_pro": ("VPN VIP Pro", 500),
    }
    if plan_id not in plans_map:
        return jsonify({"ok": False, "error": "Choisis VPN Standard ou VPN VIP Pro."}), 400

    if not (len(transcode_12) == 12 and transcode_12.isdigit()):
        return jsonify({"ok": False, "error": "Le transcode doit contenir exactement 12 chiffres."}), 400

    if not screenshot or not screenshot.filename:
        return jsonify({"ok": False, "error": "La capture d'écran du paiement est obligatoire."}), 400

    ext = os.path.splitext(screenshot.filename)[1].lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp"):
        ext = ".jpg"

    order_code = f"VPN-{secrets.token_hex(3).upper()}"
    safe_filename = f"{order_code}_{secrets.token_hex(4)}{ext}"
    save_path = os.path.join(UPLOAD_DIR, safe_filename)
    screenshot.save(save_path)

    plan_name, price_htg = plans_map[plan_id]
    now = datetime.utcnow().isoformat()
    note = "En attente de validation sur Telegram."

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO orders (
            order_code, user_id, username, plan_name, price_htg,
            transcode_12, screenshot_filename, status, admin_note, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
        """,
        (order_code, user["id"], user["username"], plan_name, price_htg, transcode_12, safe_filename, note, now, now),
    )
    order_id = cur.lastrowid
    conn.commit()
    order_row = dict(conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone())
    conn.close()

    msg_id = notify_admin_order(order_row)
    if msg_id:
        conn = get_db()
        conn.execute("UPDATE orders SET telegram_message_id = ? WHERE id = ?", (msg_id, order_id))
        conn.commit()
        conn.close()

    return jsonify(
        {
            "ok": True,
            "order": {
                "order_code": order_code,
                "plan_name": plan_name,
                "price_htg": price_htg,
                "transcode_12": transcode_12,
                "status": "pending",
                "admin_note": note,
                "created_at": now,
            },
        }
    )


@app.route("/api/reviews", methods=["GET"])
def get_reviews():
    conn = get_db()
    stats_row = conn.execute("SELECT likes_count FROM store_stats WHERE id = 1").fetchone()
    likes_count = stats_row["likes_count"] if stats_row else 0
    rows = conn.execute(
        "SELECT id, author_name, rating, comment, created_at FROM reviews ORDER BY id DESC LIMIT 40"
    ).fetchall()
    conn.close()

    reviews = [dict(r) for r in rows]
    total_reviews = len(reviews)
    avg_rating = round(sum(r["rating"] for r in reviews) / total_reviews, 1) if total_reviews else 0.0

    return jsonify(
        {
            "ok": True,
            "likes_count": likes_count,
            "total_reviews": total_reviews,
            "average_rating": avg_rating,
            "reviews": reviews,
        }
    )


@app.route("/api/like", methods=["POST"])
def add_like():
    conn = get_db()
    conn.execute("UPDATE store_stats SET likes_count = likes_count + 1 WHERE id = 1")
    conn.commit()
    row = conn.execute("SELECT likes_count FROM store_stats WHERE id = 1").fetchone()
    conn.close()
    return jsonify({"ok": True, "likes_count": row["likes_count"] if row else 0})


@app.route("/api/reviews", methods=["POST"])
def create_review():
    payload = request.get_json(silent=True) or {}
    author = (payload.get("author_name") or "").strip()
    comment = (payload.get("comment") or "").strip()
    try:
        rating = int(payload.get("rating", 5))
    except (ValueError, TypeError):
        rating = 5

    if rating < 1 or rating > 5:
        return jsonify({"ok": False, "error": "La note doit être entre 1 et 5 étoiles."}), 400
    if len(comment) < 3 or len(comment) > 280:
        return jsonify({"ok": False, "error": "Écris un avis entre 3 et 280 caractères."}), 400

    logged_user = current_user(request)
    final_author = author or (logged_user["username"] if logged_user else "Client vérifié")
    final_author = final_author[:32]
    now = datetime.utcnow().strftime("%d/%m/%Y %H:%M")

    conn = get_db()
    conn.execute(
        "INSERT INTO reviews (author_name, rating, comment, created_at) VALUES (?, ?, ?, ?)",
        (final_author, rating, comment, now),
    )
    conn.commit()
    conn.close()

    return jsonify({"ok": True})


init_db()
threading.Thread(target=telegram_polling_loop, daemon=True).start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
