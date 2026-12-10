"""
app.py — VaultMart, VERSION DURCIE
==================================
Même boutique et même panneau d'administration que le lab vulnérable, avec les
quatre vulnérabilités cibles corrigées ainsi que les problèmes connexes
découverts pendant les tests.

Chaque correction est signalée par un commentaire de bannière :

    # ===================== [FIX: SQL INJECTION] =====================

INDEX DES CORRECTIONS (fichier -> route -> marqueur)
----------------------------------------------------
INJECTION SQL       login(), index(), admin_users()      requêtes paramétrées
XSS                 templates (sans |safe) + en-tête CSP échappement auto + CSP
CSRF                verify_csrf() before_request          jeton par session
                    chaque formulaire/état modifié
IDOR                order_detail(), invoice(), account_view(), contrôles admin
MOT DE PASSE CLAIR  login()/signup(), database.py         hachages scrypt
SECRET DE SESSION   config de l'app                       clé aléatoire 0600
COOKIE DE SESSION   config de l'app                       HttpOnly + SameSite
REDIRECTION OUVERTE safe_next()                           chemins relatifs seulement
LIMITATION DE DÉBIT login()                               limite par IP
MODE DEBUG          __main__                              debug=False
FUITE D'INFOS       gestionnaires d'erreur, login()       messages génériques
CRYPTO              crypto_utils.py                       clés séparées + HMAC
EN-TÊTES SÉCURITÉ   add_security_headers()                CSP, XFO, nosniff...
"""

import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps

from flask import (
    Flask, abort, flash, redirect, render_template, request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

from crypto_utils import (
    aes_decrypt, aes_encrypt, certificate_info, load_or_create_secret,
    mask_card, order_seal, sha256_hex, sign_product, verify_product,
)
from database import DB_PATH, get_db, init_db, log_action

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

# ===================== [FIX: SESSION SECRET] =====================
# Aucun secret codé en dur. Une clé aléatoire de 32 octets est générée une fois
# et stockée avec le mode 0600 ; VAULTMART_SECRET (par ex. depuis un gestionnaire
# de secrets) la remplace.
app.secret_key = os.environ.get("VAULTMART_SECRET") or load_or_create_secret("flask.key")

app.config.update(
    # ===================== [FIX: SESSION COOKIE] =====================
    # HttpOnly empêche le JS de lire le cookie de session (bloque le vol via XSS) ;
    # SameSite=Lax bloque les POST intersites ; Secure est activé automatiquement
    # lorsque le site est servi en HTTPS (définir VAULTMART_HTTPS=1 derrière TLS).
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("VAULTMART_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1_000_000,      # 1 MB request cap
    JSON_SORT_KEYS=False,
)

init_db()
certificate_info()                     # generate the X.509 cert on first boot

CATEGORIES = ["Audio", "Input", "Displays", "Video", "Accessories", "Bags"]
IMAGES = ["headphones.svg", "keyboard.svg", "mouse.svg", "monitor.svg", "speaker.svg",
          "webcam.svg", "hub.svg", "stand.svg", "backpack.svg", "lamp.svg"]

# Hachage factice constant utilisé pour égaliser le temps de réponse lorsqu'un
# nom d'utilisateur n'existe pas, afin d'empêcher l'énumération par timing.
_DUMMY_HASH = generate_password_hash("vaultmart-dummy-password")


# ---------------------------------------------------------------------------
# fonctions utilitaires
# ---------------------------------------------------------------------------
def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    db.close()
    return row


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            flash("Please sign in to continue.", "err")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            flash("Please sign in to continue.", "err")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def safe_next(target):
    """N'autorise que les redirections relatives vers le même site.

    ===================== [FIX: OPEN REDIRECT] =====================
    Une valeur `next` comme //evil.com ou https://evil.com est rejetée, donc le
    flux de connexion ne peut pas renvoyer l'utilisateur vers un site attaquant.
    """
    if not target:
        return None
    if not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target or "\n" in target or "\r" in target:
        return None
    return target


def same_origin_referrer(fallback: str) -> str:
    """Retourne le Referer uniquement s'il pointe vers cette origine exacte.

    [FIX: OPEN REDIRECT] Le Referer est contrôlé par l'attaquant sur une requête
    directe, il n'est donc jamais utilisé comme cible de redirection sauf s'il
    commence par notre propre host_url. Tout le reste retombe sur une page
    interne sûre.
    """
    ref = request.referrer
    if ref and ref.startswith(request.host_url):
        return ref
    return fallback


def like_pattern(term: str) -> str:
    """Échappe les jokers LIKE pour que l'entrée soit comparée littéralement.

    Les requêtes paramétrées bloquent l'injection SQL ; ceci empêche en plus les
    utilisateurs de transformer `%`/`_` en caractères joker servant au DoS ou à
    l'empreinte de la base.
    """
    term = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{term}%"


# ---------------------------------------------------------------------------
# protection CSRF
# ---------------------------------------------------------------------------
def csrf_token() -> str:
    """Retourne le jeton anti-CSRF de la session (créé à la première utilisation)."""
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def verify_csrf():
    # ===================== [FIX: CSRF] =====================
    # Toute requête qui modifie l'état doit porter le jeton lié à la session
    # qui a été intégré au formulaire. Une page intersite ne peut pas lire ce
    # jeton, donc les POST forgés sont rejetés avec un code 400.
    # =======================================================
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token", "")
        expected = session.get("_csrf", "")
        if not expected or not sent or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token.")


# ---------------------------------------------------------------------------
# en-têtes de sécurité
# ---------------------------------------------------------------------------
@app.after_request
def add_security_headers(response):
    # ===================== [FIX: XSS / CLICKJACKING] =====================
    # La CSP bloque les scripts en ligne et tiers, donc même une injection de
    # balisage hypothétique ne peut pas s'exécuter ; X-Frame-Options +
    # frame-ancestors empêchent le clickjacking. (Les styles conservent
    # 'unsafe-inline' car les templates utilisent des attributs style en ligne.)
    # ====================================================================
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.path.startswith(("/account", "/admin", "/order")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    return {
        "cart_count": sum(cart.values()) if cart else 0,
        "me": current_user(),
        "categories": CATEGORIES,
    }


def cart_details():
    """Développe le panier de la session en lignes de produits et un total.

    Les valeurs sont validées contre la base, donc même une session falsifiée
    ne peut pas injecter de prix arbitraires ni de quantités négatives.
    """
    cart = session.get("cart", {})
    if not cart:
        return [], 0.0

    ids = []
    for pid in cart.keys():
        try:
            ids.append(int(pid))
        except (TypeError, ValueError):
            continue
    if not ids:
        return [], 0.0

    db = get_db()
    placeholders = ",".join("?" * len(ids))
    rows = db.execute(f"SELECT * FROM products WHERE id IN ({placeholders})", ids).fetchall()
    db.close()

    items, total = [], 0.0
    for row in rows:
        qty = max(0, min(int(cart[str(row["id"])]), max(0, row["stock"])))
        if qty == 0:
            continue
        line = row["price"] * qty
        total += line
        items.append({"product": row, "qty": qty, "line": line})
    return items, round(total, 2)


def owned_order_or_403(order_id):
    """Récupère une commande seulement si elle appartient à l'utilisateur ou à un admin.

    ===================== [FIX: IDOR] =====================
    Le contrôle de propriété central. Chaque route d'objet passe par ce helper
    (ou un contrôle équivalent), donc changer /order/2 n'expose plus la commande
    d'un autre client.
    ======================================================
    """
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        db.close()
        abort(404)
    is_owner = order["user_id"] == session.get("uid")
    is_admin = session.get("role") == "admin"
    if not is_owner and not is_admin:
        db.close()
        abort(403)
    return db, order


# ---------------------------------------------------------------------------
# boutique
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "").strip()[:40]

    db = get_db()
    if q:
        # ===================== [FIX: SQL INJECTION] =====================
        # L'entrée utilisateur n'est jamais concaténée. Elle est liée via trois
        # paramètres `?` et les jokers LIKE sont échappés.
        # ===============================================================
        pattern = like_pattern(q)
        products = db.execute(
            "SELECT * FROM products "
            "WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' "
            "OR category LIKE ? ESCAPE '\\' ORDER BY id",
            (pattern, pattern, pattern),
        ).fetchall()
    elif category:
        products = db.execute(
            "SELECT * FROM products WHERE category = ? ORDER BY id", (category,)
        ).fetchall()
    else:
        products = db.execute("SELECT * FROM products ORDER BY id").fetchall()

    all_reviews = db.execute(
        "SELECT content, username, rating FROM reviews ORDER BY id DESC LIMIT 3"
    ).fetchall()
    db.close()

    # ===================== [FIX: REFLECTED XSS] =====================
    # `q` est transmis uniquement comme donnée. index.html affiche {{ q }}
    # (échappé automatiquement) et la CSP interdit le script en ligne.
    # ===============================================================
    return render_template("index.html", products=products, q=q,
                           category=category, all_reviews=all_reviews)


@app.route("/product/<int:product_id>")
def product(product_id):
    db = get_db()
    prod = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not prod:
        db.close()
        abort(404)
    reviews = db.execute(
        "SELECT * FROM reviews WHERE product_id = ? ORDER BY id DESC", (product_id,)
    ).fetchall()
    db.close()

    signature_ok = verify_product(prod["serial"], prod["name"], prod["price"], prod["signature"])
    return render_template("product.html", p=prod, reviews=reviews, signature_ok=signature_ok)


@app.post("/product/<int:product_id>/review")
@login_required
def add_review(product_id):
    content = request.form.get("content", "").strip()
    try:
        rating = int(request.form.get("rating", "5"))
    except ValueError:
        rating = 5
    rating = max(1, min(rating, 5))

    if not content:
        flash("Review cannot be empty.", "err")
        return redirect(url_for("product", product_id=product_id))

    # ===================== [FIX: STORED XSS] =====================
    # Le contenu est stocké en texte brut et rendu avec l'échappement
    # automatique dans product.html (sans |safe). La limite de longueur réduit
    # les abus de type payload/DoS.
    # ============================================================
    db = get_db()
    prod = db.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone()
    if not prod:
        db.close()
        abort(404)
    db.execute(
        "INSERT INTO reviews (product_id, user_id, username, content, rating, created_at) "
        "VALUES (?, ?, ?, ?, ?, datetime('now','localtime'))",
        (product_id, session["uid"], session.get("username", "anonymous"),
         content[:2000], rating),
    )
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "review.create", f"product={product_id}")
    flash("Review posted. Thanks!", "ok")
    return redirect(url_for("product", product_id=product_id))


@app.route("/cart")
@login_required
def cart():
    items, total = cart_details()
    return render_template("cart.html", items=items, total=total)


@app.post("/cart/add/<int:product_id>")
@login_required
def cart_add(product_id):
    try:
        qty = int(request.form.get("qty", "1"))
    except ValueError:
        qty = 1

    db = get_db()
    prod = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    db.close()
    if not prod:
        abort(404)

    # Limite la quantité au stock disponible (ne jamais faire confiance au client).
    qty = max(1, min(qty, prod["stock"]))
    if prod["stock"] < 1:
        flash("That product is out of stock.", "err")
        return redirect(url_for("product", product_id=product_id))

    cart_data = session.get("cart", {})
    key = str(product_id)
    cart_data[key] = max(1, min(cart_data.get(key, 0) + qty, prod["stock"]))
    session["cart"] = cart_data
    flash("Added to cart.", "ok")
    # [FIX: OPEN REDIRECT] ne jamais faire aveuglément confiance au Referer.
    return redirect(same_origin_referrer(url_for("index")))


@app.post("/cart/update")
@login_required
def cart_update():
    cart_data = session.get("cart", {})
    db = get_db()
    for key, value in request.form.items():
        if not key.startswith("qty-"):
            continue
        try:
            pid = int(key[4:])
            qty = int(value)
        except ValueError:
            continue
        prod = db.execute("SELECT stock FROM products WHERE id = ?", (pid,)).fetchone()
        if not prod:
            continue
        if qty <= 0:
            cart_data.pop(str(pid), None)
        else:
            cart_data[str(pid)] = min(qty, prod["stock"])
    db.close()
    session["cart"] = cart_data
    return redirect(url_for("cart"))


@app.post("/cart/remove/<int:product_id>")
@login_required
def cart_remove(product_id):
    cart_data = session.get("cart", {})
    cart_data.pop(str(product_id), None)
    session["cart"] = cart_data
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your cart is empty.", "err")
        return redirect(url_for("index"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()[:120]
        address = request.form.get("address", "").strip()[:400]
        note = request.form.get("note", "").strip()[:400]
        pan = re.sub(r"\D", "", request.form.get("card_number", ""))[:19]
        expiry = request.form.get("expiry", "").strip()[:5]
        cvc = re.sub(r"\D", "", request.form.get("cvc", ""))[:4]

        errors = []
        if not full_name:
            errors.append("Full name is required.")
        if len(address) < 5:
            errors.append("A valid shipping address is required.")
        if not (12 <= len(pan) <= 19):
            errors.append("Card number must contain 12–19 digits.")
        if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", expiry):
            errors.append("Expiry must look like MM/YY.")
        if not (3 <= len(cvc) <= 4):
            errors.append("CVC must be 3–4 digits.")
        if errors:
            for msg in errors:
                flash(msg, "err")
            return render_template("checkout.html", items=items, total=total)

        # Revalide le stock côté serveur avant le paiement.
        db = get_db()
        try:
            for item in items:
                row = db.execute("SELECT stock FROM products WHERE id = ?",
                                 (item["product"]["id"],)).fetchone()
                if not row or row["stock"] < item["qty"]:
                    db.rollback()
                    db.close()
                    flash("Some items are no longer available in that quantity.", "err")
                    return redirect(url_for("cart"))

            # ===================== [CRYPTO: AES-256-GCM] =================
            # PAN complet chiffré au repos ; seuls les quatre derniers chiffres
            # restent en clair pour l'affichage. La séparation des clés est
            # gérée dans crypto_utils.
            # =============================================================
            ciphertext = aes_encrypt(pan)

            cur = db.execute(
                "INSERT INTO orders (user_id, total, status, full_name, address, card_last4, "
                "card_ciphertext, note, created_at) VALUES (?, ?, 'paid', ?, ?, ?, ?, ?, "
                "datetime('now','localtime'))",
                (session["uid"], total, full_name, address, pan[-4:], ciphertext, note),
            )
            order_id = cur.lastrowid
            for item in items:
                prod = item["product"]
                db.execute(
                    "INSERT INTO order_items (order_id, product_id, name, qty, price) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (order_id, prod["id"], prod["name"], item["qty"], prod["price"]),
                )
                db.execute("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?",
                           (item["qty"], prod["id"], item["qty"]))
            db.commit()
        except sqlite3.Error:
            db.rollback()
            db.close()
            flash("We could not place the order. Please try again.", "err")
            return redirect(url_for("cart"))
        db.close()

        session["cart"] = {}
        log_action(session.get("username", "?"), "order.create", f"order={order_id}")
        flash(f"Order #{order_id} placed. A receipt is available below.", "ok")
        return redirect(url_for("order_detail", order_id=order_id))

    return render_template("checkout.html", items=items, total=total)


@app.route("/orders")
@login_required
def orders():
    db = get_db()
    rows = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (session["uid"],)
    ).fetchall()
    db.close()
    return render_template("orders.html", orders=rows)


@app.route("/order/<int:order_id>")
@login_required
def order_detail(order_id):
    # ===================== [FIX: IDOR] =====================
    # Propriété vérifiée par le helper : 403 sauf pour le propriétaire ou un admin.
    # =======================================================
    db, order = owned_order_or_403(order_id)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    customer = db.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    db.close()
    seal = order_seal(order["id"], order["user_id"], order["total"])
    return render_template("order_detail.html", o=order, items=items,
                           customer=customer, seal=seal)


@app.route("/order/<int:order_id>/invoice")
@login_required
def invoice(order_id):
    # ===================== [FIX: IDOR] =====================
    db, order = owned_order_or_403(order_id)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    customer = db.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    db.close()
    seal = order_seal(order["id"], order["user_id"], order["total"])
    return render_template("invoice.html", o=order, items=items, customer=customer, seal=seal)


# ---------------------------------------------------------------------------
# comptes
# ---------------------------------------------------------------------------
@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session["uid"],)).fetchone()

    if request.method == "POST":
        # La CSRF est déjà appliquée par verify_csrf(). Une vérification du
        # mot de passe actuel est ajoutée pour qu'une session détournée ne
        # puisse pas changer l'e-mail en silence.
        current = request.form.get("current_password", "")
        email = request.form.get("email", "").strip()[:120]
        bio = request.form.get("bio", "")[:1000]

        if not check_password_hash(user["password"], current):
            db.close()
            flash("Current password is incorrect.", "err")
            return redirect(url_for("account"))
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            db.close()
            flash("Please enter a valid email address.", "err")
            return redirect(url_for("account"))

        db.execute("UPDATE users SET email = ?, bio = ? WHERE id = ?",
                   (email, bio, session["uid"]))
        db.commit()
        user = db.execute("SELECT * FROM users WHERE id = ?", (session["uid"],)).fetchone()
        flash("Profile updated.", "ok")

    my_orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (session["uid"],)
    ).fetchall()
    db.close()
    return render_template("account.html", user=user, my_orders=my_orders)


@app.route("/account/<int:user_id>")
@login_required
def account_view(user_id):
    # ===================== [FIX: IDOR] =====================
    # Un utilisateur normal ne peut voir que son propre profil ; les admins
    # peuvent voir n'importe lequel. Cela ferme aussi la fuite de mot de passe
    # en clair qui provenait de l'IDOR.
    # =======================================================
    if user_id != session.get("uid") and session.get("role") != "admin":
        abort(403)

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        db.close()
        abort(404)
    their_orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user_id,)
    ).fetchall()
    db.close()
    return render_template("account.html", user=user, my_orders=their_orders,
                           viewing_other=(user_id != session.get("uid")))


# ---------------------------------------------------------------------------
# authentification
# ---------------------------------------------------------------------------
# ===================== [FIX: RATE LIMITING] =====================
# Limiteur simple en mémoire : 8 échecs de connexion par IP toutes les 60
# secondes. En production, utiliser un stockage partagé (Redis) pour que cela
# fonctionne entre les workers.
# ===============================================================
_LOGIN_WINDOW = 60
_LOGIN_MAX = 8
_login_attempts = defaultdict(deque)


def login_blocked(key: str) -> bool:
    now = time.time()
    dq = _login_attempts[key]
    while dq and now - dq[0] > _LOGIN_WINDOW:
        dq.popleft()
    return len(dq) >= _LOGIN_MAX


def note_failed_login(key: str) -> None:
    _login_attempts[key].append(time.time())


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()[:120]

        # [FIX: PLAINTEXT PASSWORDS] politique côté serveur + hachage.
        errors = []
        if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
            errors.append("Username must be 3–24 letters, numbers or underscores.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if len(password) > 128:
            errors.append("Password is too long.")
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            errors.append("Please enter a valid email address.")
        if errors:
            for msg in errors:
                flash(msg, "err")
            return render_template("signup.html")

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, email, role, bio, created_at) "
                "VALUES (?, ?, ?, 'user', '', datetime('now','localtime'))",
                (username, generate_password_hash(password), email),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.close()
            flash("That username is already taken.", "err")
            return render_template("signup.html")
        row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        db.close()

        session.clear()
        session["uid"] = row["id"]
        session["username"] = row["username"]
        session["role"] = row["role"]
        session.permanent = True
        log_action(username, "auth.signup", f"uid={row['id']}")
        flash(f"Welcome to VaultMart, {username}!", "ok")
        return redirect(url_for("index"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    username = request.form.get("username", "") if request.method == "POST" else ""
    client_ip = request.remote_addr or "unknown"

    if request.method == "POST":
        password = request.form.get("password", "")

        # ===================== [FIX: RATE LIMITING] =====================
        if login_blocked(client_ip):
            flash("Too many failed attempts. Try again in a minute.", "err")
            return render_template("login.html", username=username), 429
        # ===============================================================

        # ===================== [FIX: SQL INJECTION] =====================
        # Le nom d'utilisateur est lié avec `?` ; le mot de passe est vérifié
        # avec check_password_hash() contre le hachage scrypt stocké.
        # `admin' --` n'est plus qu'un nom d'utilisateur qui n'existe pas.
        # ===============================================================
        db = get_db()
        try:
            row = db.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        except sqlite3.Error:
            db.close()
            # [FIX: INFO LEAK] ne jamais renvoyer les erreurs de base au client.
            flash("Sign-in failed. Please try again.", "err")
            return render_template("login.html", username="")
        db.close()

        if row is None:
            # Consomme un temps équivalent pour éviter l'énumération par timing.
            check_password_hash(_DUMMY_HASH, password)
            valid = False
        else:
            valid = check_password_hash(row["password"], password)

        if valid:
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            session.permanent = True
            _login_attempts.pop(client_ip, None)
            log_action(row["username"], "auth.login", "ok")
            flash(f"Signed in as {row['username']}.", "ok")

            # [FIX: OPEN REDIRECT] uniquement des chemins relatifs vers le même site.
            target = safe_next(request.args.get("next") or request.form.get("next"))
            if row["role"] == "admin":
                return redirect(target or url_for("admin_dashboard"))
            return redirect(target or url_for("index"))

        note_failed_login(client_ip)
        log_action(username[:40] or "?", "auth.login.failed", "invalid credentials")
        # [FIX: INFO LEAK] message identique pour utilisateur inconnu et mot de passe incorrect.
        flash("Invalid username or password.", "err")
        return render_template("login.html", username=username)

    return render_template("login.html", username="")


@app.post("/logout")
def logout():
    # [FIX: CSRF] la déconnexion est un POST et est couverte par verify_csrf().
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# panneau d'administration
# ---------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        "products": db.execute("SELECT COUNT(*) c FROM products").fetchone()["c"],
        "orders": db.execute("SELECT COUNT(*) c FROM orders").fetchone()["c"],
        "revenue": db.execute("SELECT COALESCE(SUM(total),0) s FROM orders").fetchone()["s"],
    }
    recent = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id "
        "ORDER BY o.id DESC LIMIT 6"
    ).fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 8").fetchall()
    db.close()
    return render_template("admin/dashboard.html", stats=stats, recent=recent, logs=logs)


@app.route("/admin/users")
@admin_required
def admin_users():
    q = request.args.get("q", "").strip()[:100]
    db = get_db()
    if q:
        # ===================== [FIX: SQL INJECTION] =====================
        # Même modèle paramétré que la recherche de la boutique.
        # ===============================================================
        pattern = like_pattern(q)
        users = db.execute(
            "SELECT * FROM users WHERE username LIKE ? ESCAPE '\\' "
            "OR email LIKE ? ESCAPE '\\' OR role LIKE ? ESCAPE '\\' ORDER BY id",
            (pattern, pattern, pattern),
        ).fetchall()
    else:
        users = db.execute("SELECT * FROM users ORDER BY id").fetchall()
    db.close()
    return render_template("admin/users.html", users=users, q=q)


@app.route("/admin/user/<int:user_id>")
@admin_required
def admin_user_detail(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        db.close()
        abort(404)
    their_orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user_id,)
    ).fetchall()
    db.close()
    return render_template("admin/user_detail.html", user=user, orders=their_orders)


@app.post("/admin/user/<int:user_id>/role")
@admin_required
def admin_user_role(user_id):
    # [FIX: CSRF] POST + jeton appliqués par verify_csrf().
    role = request.form.get("role", "user")
    if role not in ("user", "admin"):
        role = "user"

    # Empêche de verrouiller la boutique hors de son dernier administrateur et
    # empêche une auto-rétrogradation par erreur.
    if user_id == session.get("uid"):
        flash("You cannot change your own role.", "err")
        return redirect(url_for("admin_user_detail", user_id=user_id))

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        db.close()
        abort(404)
    if target["role"] == "admin" and role == "user":
        admins = db.execute("SELECT COUNT(*) c FROM users WHERE role = 'admin'").fetchone()["c"]
        if admins <= 1:
            db.close()
            flash("Cannot demote the last administrator.", "err")
            return redirect(url_for("admin_user_detail", user_id=user_id))

    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "admin.user.role", f"uid={user_id} role={role}")
    flash(f"Role updated for user #{user_id}.", "ok")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.post("/admin/user/<int:user_id>/delete")
@admin_required
def admin_user_delete(user_id):
    # ===================== [FIX: CSRF via GET] =====================
    # Les actions destructrices sont uniquement en POST et protégées par jeton ;
    # un GET ou une balise <img> ne peut plus rien supprimer.
    # =============================================================
    if user_id == session.get("uid"):
        flash("You cannot delete your own account here.", "err")
        return redirect(url_for("admin_users"))

    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        db.close()
        abort(404)

    if target["role"] == "admin":
        admins = db.execute("SELECT COUNT(*) c FROM users WHERE role = 'admin'").fetchone()["c"]
        if admins <= 1:
            db.close()
            flash("Cannot delete the last administrator.", "err")
            return redirect(url_for("admin_users"))

    # Supprime d'abord les lignes dépendantes, puis le compte (compatible FK).
    db.execute(
        "DELETE FROM order_items WHERE order_id IN "
        "(SELECT id FROM orders WHERE user_id = ?)", (user_id,)
    )
    db.execute("DELETE FROM orders WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM reviews WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "admin.user.delete", f"uid={user_id}")
    flash(f"User #{user_id} deleted.", "ok")
    return redirect(url_for("admin_users"))


@app.route("/admin/products")
@admin_required
def admin_products():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    db.close()
    return render_template("admin/products.html", products=products)


@app.route("/admin/product/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:120]
        description = request.form.get("description", "").strip()[:2000]
        try:
            price = max(0.0, float(request.form.get("price", "0")))
            stock = max(0, int(request.form.get("stock", "0")))
        except ValueError:
            flash("Price and stock must be numbers.", "err")
            return render_template("admin/product_form.html", product=None)
        category = request.form.get("category", "Accessories")
        image = request.form.get("image", "hub.svg")
        serial = request.form.get("serial") or f"VM-{secrets.token_hex(3).upper()}"

        if category not in CATEGORIES:
            category = "Accessories"
        if image not in IMAGES:
            image = "hub.svg"
        if not name:
            flash("Name is required.", "err")
            return render_template("admin/product_form.html", product=None)

        db = get_db()
        try:
            db.execute(
                "INSERT INTO products (name, description, price, stock, category, image, serial, signature) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, description, price, stock, category, image, serial,
                 sign_product(serial, name, price)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.close()
            flash("That serial already exists.", "err")
            return render_template("admin/product_form.html", product=None)
        db.close()
        log_action(session.get("username", "?"), "admin.product.create", name)
        flash("Product created and signed with HMAC-SHA256.", "ok")
        return redirect(url_for("admin_products"))

    return render_template("admin/product_form.html", product=None)


@app.route("/admin/product/<int:product_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(product_id):
    db = get_db()
    prod = db.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not prod:
        db.close()
        abort(404)

    if request.method == "POST":
        name = request.form.get("name", "").strip()[:120]
        description = request.form.get("description", "").strip()[:2000]
        try:
            price = max(0.0, float(request.form.get("price", "0")))
            stock = max(0, int(request.form.get("stock", "0")))
        except ValueError:
            db.close()
            flash("Price and stock must be numbers.", "err")
            return redirect(url_for("admin_product_edit", product_id=product_id))
        category = request.form.get("category", prod["category"])
        image = request.form.get("image", prod["image"])
        if not name:
            db.close()
            flash("Name is required.", "err")
            return redirect(url_for("admin_product_edit", product_id=product_id))
        if category not in CATEGORIES:
            category = prod["category"]
        if image not in IMAGES:
            image = prod["image"]

        db.execute(
            "UPDATE products SET name=?, description=?, price=?, stock=?, category=?, "
            "image=?, signature=? WHERE id=?",
            (name, description, price, stock, category, image,
             sign_product(prod["serial"], name, price), product_id),
        )
        db.commit()
        db.close()
        log_action(session.get("username", "?"), "admin.product.update", f"pid={product_id}")
        flash("Product updated and re-signed.", "ok")
        return redirect(url_for("admin_products"))

    db.close()
    return render_template("admin/product_form.html", product=prod)


@app.post("/admin/product/<int:product_id>/delete")
@admin_required
def admin_product_delete(product_id):
    # [FIX: CSRF via GET] POST uniquement + jeton.
    db = get_db()
    prod = db.execute("SELECT id, name FROM products WHERE id = ?", (product_id,)).fetchone()
    if not prod:
        db.close()
        abort(404)
    # Préserve l'intégrité référentielle : supprime d'abord les lignes de
    # commande qui y font référence.
    db.execute("DELETE FROM order_items WHERE product_id = ?", (product_id,))
    db.execute("DELETE FROM reviews WHERE product_id = ?", (product_id,))
    db.execute("DELETE FROM products WHERE id = ?", (product_id,))
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "admin.product.delete", f"pid={product_id}")
    flash(f"Product #{product_id} deleted.", "ok")
    return redirect(url_for("admin_products"))


@app.route("/admin/orders")
@admin_required
def admin_orders():
    db = get_db()
    rows = db.execute(
        "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"
    ).fetchall()
    db.close()
    return render_template("admin/orders.html", orders=rows)


@app.post("/admin/order/<int:order_id>/delete")
@admin_required
def admin_order_delete(order_id):
    # [FIX: CSRF via GET] POST uniquement + jeton.
    db = get_db()
    order = db.execute("SELECT id FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        db.close()
        abort(404)
    db.execute("DELETE FROM order_items WHERE order_id = ?", (order_id,))
    db.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "admin.order.delete", f"order={order_id}")
    flash(f"Order #{order_id} deleted.", "ok")
    return redirect(url_for("admin_orders"))


@app.route("/admin/vault")
@admin_required
def admin_vault():
    # Réservé aux admins ; les clés restent dans instance/keys. En production,
    # la garde des clés relève d'un KMS et l'accès devrait être authentifié en
    # deux étapes + audité.
    db = get_db()
    rows = db.execute(
        "SELECT o.id, o.user_id, u.username, o.card_last4, o.card_ciphertext, o.total "
        "FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"
    ).fetchall()
    decrypted = []
    for row in rows:
        try:
            pan = aes_decrypt(row["card_ciphertext"])
            plain = " ".join(pan[i:i + 4] for i in range(0, len(pan), 4)) if len(pan) == 16 else pan
        except Exception:
            plain = "<decryption failed: ciphertext integrity check failed>"
        decrypted.append({
            "id": row["id"],
            "username": row["username"],
            "masked": mask_card(row["card_last4"]),
            "pan": plain,
            "total": row["total"],
        })
    db.close()
    return render_template("admin/vault.html", rows=decrypted)


@app.route("/admin/cert")
@admin_required
def admin_cert():
    db = get_db()
    products = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    db.close()
    checks = [
        {
            "id": p["id"], "name": p["name"], "serial": p["serial"],
            "signature": p["signature"],
            "ok": verify_product(p["serial"], p["name"], p["price"], p["signature"]),
        }
        for p in products
    ]
    info = certificate_info()
    return render_template("admin/cert.html", cert=info, checks=checks,
                           sha_example=sha256_hex("VaultMart sample payload"))


@app.route("/admin/audit")
@admin_required
def admin_audit():
    db = get_db()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100").fetchall()
    db.close()
    return render_template("admin/audit.html", logs=logs)


# ---------------------------------------------------------------------------
# erreurs — génériques, sans traces de pile ni texte SQL
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400,
                           message="Bad request — missing or invalid CSRF token."), 400


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You do not have access to that resource."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="That page does not exist."), 404


@app.errorhandler(500)
def server_error(_e):
    # [FIX: INFO LEAK] ne jamais afficher les détails d'exception au client.
    return render_template("error.html", code=500,
                           message="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5001"))
    print("=" * 64)
    print(f" VaultMart FIXED build running at http://127.0.0.1:{port}")
    print(f" SQLite database: {DB_PATH}")
    print(" Debug mode: OFF")
    print("=" * 64)
    # ===================== [FIX: DEBUG MODE] =====================
    # debug=False désactive le débogueur interactif Werkzeug et les traces de
    # pile dans les réponses. En production, exécuter derrière un vrai serveur WSGI.
    # =============================================================
    app.run(host="127.0.0.1", port=port, debug=False)
