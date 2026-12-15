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

BASE_STARS_OFFSET = 400
DB_LOCK = threading.Lock()

app = Flask(__name__, static_folder=WEB_APP_DIR, static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with DB_LOCK:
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
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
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
    return hashlib.sha256(f"{ua}|{custom_dev}".encode("utf-8")).hexdigest()[:32]


def current_user(req):
    auth = req.headers.get("Authorization", "")
    token = auth.split(" ", 1)[1].strip() if auth.startswith("Bearer ") else ""
    if not token:
        token = (req.cookies.get("vpn_auto_token") or "").strip()
    if not token:
        return None

    t_hash = hash_token(token)
    dev_fp = compute_device_fp(req)
    with DB_LOCK:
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


def add_user_notification(user_id: int, title: str, message: str):
    now = datetime.utcnow().strftime("%d/%m/%Y %H:%M")
    with DB_LOCK:
        conn = get_db()
        conn.execute(
            "INSERT INTO notifications (user_id, title, message, is_read, created_at) VALUES (?, ?, ?, 0, ?)",
            (user_id, title, message, now),
        )
        conn.commit()
        conn.close()


def telegram_api(method: str, data=None, files=None):
    if not BOT_TOKEN:
        return {"ok": False, "description": "BOT_TOKEN manquant"}
    try:
        resp = requests.post(f"https://api.telegram.org/bot{BOT_TOKEN}/{method}", data=data, files=files, timeout=20)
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
        f"📱 <b>Natcash :</b> <code>{NATCASH_NUMBER}</code>\n"
        f"🕒 <b>Date :</b> {order_row['created_at']}"
    )

    reply_markup = json.dumps(
        {
            "inline_keyboard": [
                [
                    {"text": "✅ Approuver (Livraison 2h-3h)", "callback_data": f"approve:{order_row['order_code']}"},
                    {"text": "❌ Refuser", "callback_data": f"reject:{order_row['order_code']}"},
                ]
            ]
        }
    )

    img_path = os.path.join(UPLOAD_DIR, order_row["screenshot_filename"])
    if os.path.exists(img_path):
        with open(img_path, "rb") as img_file:
            res = telegram_api(
                "sendPhoto",
                data={"chat_id": ADMIN_CHAT_ID, "caption": caption, "parse_mode": "HTML", "reply_markup": reply_markup},
                files={"photo": img_file},
            )
    else:
        res = telegram_api(
            "sendMessage",
            data={"chat_id": ADMIN_CHAT_ID, "text": caption, "parse_mode": "HTML", "reply_markup": reply_markup},
        )

    if res.get("ok") and res.get("result"):
        return res["result"].get("message_id")
    return None


def update_order_status(order_code: str, new_status: str):
    now = datetime.utcnow().isoformat()
    with DB_LOCK:
        conn = get_db()
        order = conn.execute("SELECT * FROM orders WHERE order_code = ?", (order_code,)).fetchone()
        if not order:
            conn.close()
            return None

        if new_status == "approved":
            note = "Commande approuvée ! Ton accès sera livré dans 2 à 3 heures (pense à laisser un avis en étoiles)."
            notif_title = f"✅ Commande {order_code} approuvée"
            notif_msg = f"Ton offre {order['plan_name']} est approuvée. Livraison prévue sous 2 à 3 heures."
        else:
            note = "Commande refusée. Vérifie ton transcode à 12 chiffres ou ta capture d'écran puis réessaie."
            notif_title = f"❌ Commande {order_code} refusée"
            notif_msg = "Paiement ou transcode non validé. Tu peux soumettre une nouvelle preuve ou contacter @Kaizen_sensi."

        conn.execute(
            "UPDATE orders SET status = ?, admin_note = ?, updated_at = ? WHERE order_code = ?",
            (new_status, note, now, order_code),
        )
        conn.commit()
        updated = dict(conn.execute("SELECT * FROM orders WHERE order_code = ?", (order_code,)).fetchone())
        conn.close()

    add_user_notification(updated["user_id"], notif_title, notif_msg)
    return updated


def telegram_polling_loop():
    if not BOT_TOKEN:
        return
    offset = 0
    while True:
        try:
            resp = requests.get(
                f"https://api.telegram.org/bot{BOT_TOKEN}/getUpdates",
                params={"timeout": 25, "offset": offset},
                timeout=35,
            )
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
                            data={"callback_query_id": cb_id, "text": "Action réservée à l'admin.", "show_alert": True},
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
                                data={"callback_query_id": cb_id, "text": f"{code} : {label}"},
                            )
                            msg = cb.get("message", {})
                            chat_id = msg.get("chat", {}).get("id")
                            msg_id = msg.get("message_id")
                            if chat_id and msg_id and updated:
                                old_text = msg.get("caption") or msg.get("text") or ""
                                status_line = f"\n\n📌 <b>STATUT :</b> {label}"
                                method = "editMessageCaption" if msg.get("caption") is not None else "editMessageText"
                                field = "caption" if msg.get("caption") is not None else "text"
                                telegram_api(
                                    method,
                                    data={"chat_id": chat_id, "message_id": msg_id, field: old_text + status_line, "parse_mode": "HTML"},
                                )
        except Exception:
            time.sleep(4)


@app.errorhandler(413)
def handle_large_file(_):
    return jsonify({"ok": False, "error": "La capture d'écran dépasse la limite de 8 Mo."}), 413


@app.errorhandler(404)
def handle_404(err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Route API introuvable."}), 404
    index_path = os.path.join(WEB_APP_DIR, "index.html")
    if os.path.isfile(index_path):
        return send_from_directory(WEB_APP_DIR, "index.html")
    return jsonify({"ok": False, "error": "index.html introuvable."}), 404


@app.errorhandler(500)
def handle_500(err):
    return jsonify({"ok": False, "error": "Erreur interne du serveur."}), 500


@app.route("/")
def serve_index():
    return send_from_directory(WEB_APP_DIR, "index.html")


@app.route("/<path:filename>")
def serve_static_files(filename):
    if filename.startswith("api/"):
        return jsonify({"ok": False, "error": "Route introuvable."}), 404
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
            "gift_pass_name": "Cadeau Pass • Aura Drop",
            "telegram_username": TELEGRAM_CONTACT,
            "telegram_url": f"https://t.me/{TELEGRAM_CONTACT}",
            "natcash_number": NATCASH_NUMBER,
            "vip_banner": "⭐ VPN VIP Pro : Accès prioritaire, haute vitesse & bonus exclusifs dans le Cadeau Pass.",
            "gift_drops": [
                {
                    "title": "Pack Découverte & Bonus Membres",
                    "tag": "Cadeau Pass",
                    "detail": "Réception des accès VPN validés sous 2 à 3 heures et bonus gratuits partagés par l'admin.",
                },
                {
                    "title": "Avantage VIP Pro (500 HTG)",
                    "tag": "Priorité VIP",
                    "detail": "Traitement prioritaire des commandes et accès privilégié aux drops de la communauté.",
                },
            ],
            "plans": [
                {
                    "id": "standard",
                    "name": "VPN Standard",
                    "price_htg": 250,
                    "badge": "Essentiel",
                    "features": [
                        "Connexion stable et fluide",
                        "Livraison sous 2 à 3 heures après validation",
                        "Historique complet dans ton compte",
                    ],
                },
                {
                    "id": "vip_pro",
                    "name": "VPN VIP Pro",
                    "price_htg": 500,
                    "badge": "Recommandé VIP",
                    "features": [
                        "Priorité élevée sur le traitement",
                        "Bonus & accès mis en avant dans Cadeau Pass",
                        "Support direct sur Telegram",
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
    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    dev_fp = compute_device_fp(request)

    with DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, pw_hash, now),
            )
            user_id = cur.lastrowid
            cur.execute(
                "INSERT INTO sessions (user_id, token_hash, device_fp, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                (user_id, t_hash, dev_fp, now, now),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return jsonify({"ok": False, "error": "Ce nom d'utilisateur est déjà pris."}), 409
        conn.close()

    add_user_notification(
        user_id,
        "🎉 Bienvenue sur GOGETA & GOHAN VPN",
        "Ton compte est enregistré. Tes anciens achats et notifications apparaîtront ici.",
    )

    resp = jsonify({"ok": True, "token": raw_token, "user": {"id": user_id, "username": username}})
    resp.set_cookie("vpn_auto_token", raw_token, httponly=True, samesite="Lax", max_age=60 * 60 * 24 * 60)
    return resp


@app.route("/api/auth/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = (payload.get("password") or "").strip()

    with DB_LOCK:
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            conn.close()
            return jsonify({"ok": False, "error": "Nom d'utilisateur ou mot de passe incorrect."}), 401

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
        return jsonify({"ok": True, "authenticated": False}), 200
    return jsonify({"ok": True, "authenticated": True, "user": user}), 200


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    auth = request.headers.get("Authorization", "")
    token = auth.split(" ", 1)[1].strip() if auth.startswith("Bearer ") else (request.cookies.get("vpn_auto_token") or "")
    if token:
        with DB_LOCK:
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
    with DB_LOCK:
        conn = get_db()
        rows = conn.execute(
            "SELECT id, order_code, plan_name, price_htg, transcode_12, status, admin_note, created_at, updated_at FROM orders WHERE user_id = ? ORDER BY id DESC",
            (user["id"],),
        ).fetchall()
        notifs = conn.execute(
            "SELECT
