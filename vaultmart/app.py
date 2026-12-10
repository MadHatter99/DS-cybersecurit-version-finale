"""
app.py -- VaultMart, a deliberately vulnerable Flask e-commerce lab
====================================================================

THIS APPLICATION IS INTENTIONALLY INSECURE.  Run it locally only.
Every vulnerability is marked with a banner comment like:

    # ===================== [VULN: SQL INJECTION] =====================

VULNERABILITY MAP (file -> route -> line marker)
------------------------------------------------
SQL INJECTION          app.py  /login                    (query built with f-string)
                       app.py  /            (search q)   (LIKE '%...%' concat)
                       app.py  /admin/users  (search q) (LIKE '%...%' concat)
XSS (stored)           app.py  /product/<id>/review      (review body stored raw)
                       templates/product.html            ({{ review.content|safe }})
XSS (reflected)        app.py  /                         (q echoed raw)
                       templates/index.html              ({{ q|safe }})
XSS (DOM/other)        templates/account.html            (bio rendered |safe)
CSRF                   app.py  every state-changing POST (no token check at all)
                       app.py  /admin/user/<id>/delete   (state change over GET)
                       app.py  /account                  (email change, no token)
                       static/csrf_poc.html              (attacker page demo)
IDOR                   app.py  /order/<id>               (no ownership check)
                       app.py  /order/<id>/invoice       (no ownership check)
                       app.py  /account/<id>             (any user reads any profile)
CRYPTO                 crypto_utils.py                    (AES-GCM, SHA-256, X.509)
                       app.py  /admin/vault              (decrypts stored PANs)
                       app.py  /admin/cert               (cert + signatures)
PLAINTEXT PASSWORDS    database.py                       (password column, no hashing)
"""

import os
import sqlite3

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, session, url_for
)

from crypto_utils import (
    aes_decrypt, aes_encrypt, certificate_info, mask_card, order_seal,
    sha256_hex, sign_product, verify_product,
)
from database import DB_PATH, get_db, init_db, log_action

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
# VULN CONTEXT: a hard-coded, guessable session secret lets an attacker forge
# signed session cookies (flask-unsign) and become admin.  Kept simple on
# purpose for the lab.
app.secret_key = os.environ.get("VAULTMART_SECRET", "vaultmart-dev-secret-key")

# LAB TWEAK: Flask enables HttpOnly by default, which would stop
# `document.cookie` theft via XSS.  Disabled here so the XSS exercise shows
# the classic cookie-exfiltration impact.  (A real app SHOULD keep HttpOnly on.)
app.config["SESSION_COOKIE_HTTPONLY"] = False

CATEGORIES = ["Audio", "Input", "Displays", "Video", "Accessories", "Bags"]
IMAGES = ["headphones.svg", "keyboard.svg", "mouse.svg", "monitor.svg", "speaker.svg",
          "webcam.svg", "hub.svg", "stand.svg", "backpack.svg", "lamp.svg"]

init_db()
certificate_info()          # generate the X.509 cert on first boot


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def current_user():
    """Load the logged-in user row from SQLite (or None)."""
    uid = session.get("uid")
    if not uid:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    db.close()
    return row


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            flash("Please sign in to continue.", "err")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            flash("Please sign in to continue.", "err")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    return {
        "cart_count": sum(cart.values()) if cart else 0,
        "me": current_user(),
        "categories": CATEGORIES,
    }


@app.teardown_appcontext
def close_db(_exc):
    pass  # connections are opened/closed per request in each view


def cart_details():
    """Expand the session cart into product rows and a total."""
    cart = session.get("cart", {})
    if not cart:
        return [], 0.0
    db = get_db()
    ids = [int(pid) for pid in cart.keys()]
    placeholders = ",".join("?" * len(ids))
    rows = db.execute(f"SELECT * FROM products WHERE id IN ({placeholders})", ids).fetchall()
    db.close()
    items, total = [], 0.0
    for row in rows:
        qty = int(cart[str(row["id"])])
        line = row["price"] * qty
        total += line
        items.append({"product": row, "qty": qty, "line": line})
    return items, round(total, 2)


# ---------------------------------------------------------------------------
# storefront
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()

    db = get_db()
    if q:
        # ===================== [VULN: SQL INJECTION] =====================
        # The user-controlled `q` is interpolated straight into the SQL.
        # Try:  ' UNION SELECT 1,username,password,1,1,1,1,1,1,1 FROM users--
        # or:   %' OR 1=1--
        # =================================================================
        sql = (
            "SELECT * FROM products "
            f"WHERE name LIKE '%{q}%' OR description LIKE '%{q}%' OR category LIKE '%{q}%' "
            "ORDER BY id"
        )
        products = db.execute(sql).fetchall()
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

    # VULN CONTEXT: `q` is passed to the template and printed with |safe,
    # producing reflected XSS via /?q=<script>...</script>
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

    # VULN CONTEXT: the signature is verified server-side, but the review
    # content is NOT sanitised -- it is rendered raw in product.html.
    return render_template("product.html", p=prod, reviews=reviews, signature_ok=signature_ok)


@app.post("/product/<int:product_id>/review")
@login_required
def add_review(product_id):
    content = request.form.get("content", "").strip()
    rating = int(request.form.get("rating", 5) or 5)

    # ===================== [VULN: STORED XSS] =========================
    # No html.escape(), no bleach, no CSP. Whatever is typed is stored and
    # later rendered with |safe.  Payload: <img src=x onerror=alert(document.cookie)>
    # ==================================================================
    db = get_db()
    prod = db.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone()
    if not prod:
        db.close()
        abort(404)
    db.execute(
        "INSERT INTO reviews (product_id, user_id, username, content, rating, created_at) "
        "VALUES (?, ?, ?, ?, ?, datetime('now','localtime'))",
        (product_id, session["uid"], session.get("username", "anonymous"), content, rating),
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
    # VULN: no CSRF token -- a third-party page can add items (minor), but the
    # same pattern applies to every POST in this app.
    cart = session.get("cart", {})
    key = str(product_id)
    cart[key] = cart.get(key, 0) + int(request.form.get("qty", 1) or 1)
    session["cart"] = cart
    flash("Added to cart.", "ok")
    return redirect(request.referrer or url_for("index"))


@app.post("/cart/update")
@login_required
def cart_update():
    cart = session.get("cart", {})
    for key, value in request.form.items():
        if key.startswith("qty-"):
            pid = key[4:]
            try:
                qty = int(value)
            except ValueError:
                qty = 1
            if qty <= 0:
                cart.pop(pid, None)
            else:
                cart[pid] = qty
    session["cart"] = cart
    return redirect(url_for("cart"))


@app.post("/cart/remove/<int:product_id>")
@login_required
def cart_remove(product_id):
    cart = session.get("cart", {})
    cart.pop(str(product_id), None)
    session["cart"] = cart
    return redirect(url_for("cart"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    items, total = cart_details()
    if not items:
        flash("Your cart is empty.", "err")
        return redirect(url_for("index"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        address = request.form.get("address", "").strip()
        note = request.form.get("note", "").strip()
        pan = request.form.get("card_number", "").replace(" ", "")
        expiry = request.form.get("expiry", "")
        cvc = request.form.get("cvc", "")

        if not (full_name and address and len(pan) >= 12):
            flash("Please fill in the delivery and card details.", "err")
            return render_template("checkout.html", items=items, total=total)

        # ===================== [CRYPTO: AES-256-GCM] ===================
        # The full card number is encrypted at rest with AES-256-GCM.
        # Only the last 4 digits are stored separately for the UI.  The
        # ciphertext is reversible by anyone who can read the key file
        # (instance/keys/app_secret.key) or reach /admin/vault.
        # ===============================================================
        ciphertext = aes_encrypt(pan)

        db = get_db()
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
            db.execute("UPDATE products SET stock = stock - ? WHERE id = ?",
                       (item["qty"], prod["id"]))
        db.commit()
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


# ======================= [VULN: IDOR -- ORDER] =============================
# There is NO ownership check here.  Any logged-in user can iterate
# /order/1, /order/2, ... and read every customer's address, order contents
# and card last-4.  The same flaw exists on /order/<id>/invoice.
# ===========================================================================
@app.route("/order/<int:order_id>")
@login_required
def order_detail(order_id):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        db.close()
        abort(404)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    customer = db.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    db.close()
    seal = order_seal(order["id"], order["user_id"], order["total"])
    return render_template("order_detail.html", o=order, items=items,
                           customer=customer, seal=seal)


@app.route("/order/<int:order_id>/invoice")
@login_required
def invoice(order_id):
    # VULN: IDOR again -- no check that order.user_id == session['uid'].
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        db.close()
        abort(404)
    items = db.execute("SELECT * FROM order_items WHERE order_id = ?", (order_id,)).fetchall()
    customer = db.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    db.close()
    seal = order_seal(order["id"], order["user_id"], order["total"])
    return render_template("invoice.html", o=order, items=items, customer=customer, seal=seal)


# ---------------------------------------------------------------------------
# accounts
# ---------------------------------------------------------------------------
@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session["uid"],)).fetchone()

    if request.method == "POST":
        # ===================== [VULN: CSRF] ============================
        # Email / bio can be changed with a plain POST and no anti-CSRF
        # token, so any page can silently rewrite the victim's profile.
        # ===============================================================
        email = request.form.get("email", "").strip()
        bio = request.form.get("bio", "")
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


# ======================= [VULN: IDOR -- PROFILE] ===========================
# /account/<id> lets any authenticated user read ANY other user's profile,
# including their PLAINTEXT password (see templates/account.html) and email.
# Try /account/1 to read the admin's credentials.
# ===========================================================================
@app.route("/account/<int:user_id>")
@login_required
def account_view(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        db.close()
        abort(404)
    their_orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user_id,)
    ).fetchall()
    db.close()
    return render_template("account.html", user=user, my_orders=their_orders, viewing_other=True)


# ---------------------------------------------------------------------------
# authentication
# ---------------------------------------------------------------------------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")     # stored as-is, plaintext
        email = request.form.get("email", "").strip()

        if not username or not password:
            flash("Username and password are required.", "err")
            return render_template("signup.html")

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, email, role, bio, created_at) "
                "VALUES (?, ?, ?, 'user', '', datetime('now','localtime'))",
                (username, password, email),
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
        log_action(username, "auth.signup", f"uid={row['id']}")
        flash(f"Welcome to VaultMart, {username}!", "ok")
        return redirect(url_for("index"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # ===================== [VULN: SQL INJECTION] ====================
        # Classic auth bypass.  The credentials are concatenated into the
        # query, so these both work:
        #     username: admin' --
        #     username: ' OR '1'='1' --
        # (any password).  The first row returned is used as the identity.
        # ================================================================
        query = (
            f"SELECT * FROM users WHERE username = '{username}' "
            f"AND password = '{password}'"
        )
        db = get_db()
        try:
            row = db.execute(query).fetchone()
        except sqlite3.Error as exc:
            db.close()
            # VULN: raw SQL error text is reflected back to the user.
            flash(f"Database error: {exc}", "err")
            return render_template("login.html", username=username)

        if row:
            session.clear()
            session["uid"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            db.close()
            log_action(row["username"], "auth.login", "password=PLAINTEXT-CHECK")
            flash(f"Signed in as {row['username']}.", "ok")
            nxt = request.args.get("next") or request.form.get("next")
            if row["role"] == "admin":
                return redirect(nxt or url_for("admin_dashboard"))
            return redirect(nxt or url_for("index"))

        db.close()
        flash("Invalid username or password.", "err")
        return render_template("login.html", username=username)

    return render_template("login.html", username="")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# admin panel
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
    q = request.args.get("q", "").strip()
    db = get_db()
    if q:
        # ===================== [VULN: SQL INJECTION] ===================
        # Same concatenation bug as the storefront search.
        # Try: ' UNION SELECT 1,username,password,email,role,bio,1 FROM users--
        # ===============================================================
        sql = (
            "SELECT * FROM users WHERE username LIKE '%{0}%' OR email LIKE '%{0}%' "
            "OR role LIKE '%{0}%' ORDER BY id"
        ).format(q)
        users = db.execute(sql).fetchall()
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
    # VULN: no CSRF token.  An attacker page can POST role=admin for itself
    # (if it can reach this endpoint with the admin's cookie).
    role = request.form.get("role", "user")
    if role not in ("user", "admin"):
        role = "user"
    db = get_db()
    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    db.close()
    log_action(session.get("username", "?"), "admin.user.role", f"uid={user_id} role={role}")
    flash(f"Role updated for user #{user_id}.", "ok")
    return redirect(url_for("admin_user_detail", user_id=user_id))


# ======================= [VULN: CSRF via GET] ==============================
# Deleting a user is a state-changing action exposed as a GET link with no
# token and no confirmation.  <img src="/admin/user/2/delete"> on any page
# an admin visits will delete user #2.
# ===========================================================================
@app.get("/admin/user/<int:user_id>/delete")
@admin_required
def admin_user_delete(user_id):
    if user_id == session.get("uid"):
        flash("You cannot delete your own account here.", "err")
        return redirect(url_for("admin_users"))
    db = get_db()
    # Clean up dependent rows first (orders/reviews reference the user), then
    # delete the account itself.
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
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price = float(request.form.get("price", 0) or 0)
        stock = int(request.form.get("stock", 0) or 0)
        category = request.form.get("category", "Accessories")
        image = request.form.get("image", "hub.svg")
        serial = request.form.get("serial") or f"VM-{os.urandom(3).hex().upper()}"

        db = get_db()
        db.execute(
            "INSERT INTO products (name, description, price, stock, category, image, serial, signature) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (name, description, price, stock, category, image, serial,
             sign_product(serial, name, price)),
        )
        db.commit()
        db.close()
        log_action(session.get("username", "?"), "admin.product.create", name)
        flash("Product created and signed with SHA-256.", "ok")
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
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        price = float(request.form.get("price", 0) or 0)
        stock = int(request.form.get("stock", 0) or 0)
        category = request.form.get("category", "Accessories")
        image = request.form.get("image", prod["image"])
        # Re-sign whenever the signed fields change.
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


@app.get("/admin/product/<int:product_id>/delete")
@admin_required
def admin_product_delete(product_id):
    # VULN: state change over GET, no CSRF token (same class as user delete).
    db = get_db()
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


@app.get("/admin/order/<int:order_id>/delete")
@admin_required
def admin_order_delete(order_id):
    db = get_db()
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
    # ===================== [CRYPTO: AES-GCM at rest] ==================
    # Every checkout stores AES-256-GCM(card PAN).  This page decrypts all
    # of them for the admin.  Anyone with DB read access + the key file
    # (instance/keys/app_secret.key) can do the same offline.
    # =================================================================
    db = get_db()
    rows = db.execute(
        "SELECT o.id, o.user_id, u.username, o.card_last4, o.card_ciphertext, o.total "
        "FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC"
    ).fetchall()
    decrypted = []
    for row in rows:
        try:
            pan = aes_decrypt(row["card_ciphertext"])
            plain = " ".join([pan[i:i + 4] for i in range(0, len(pan), 4)]) if len(pan) == 16 else pan
        except Exception as exc:                      # tampered ciphertext
            plain = f"<decryption failed: {exc}>"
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
# errors
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="Admins only. Nice try."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="That page does not exist."), 404


if __name__ == "__main__":
    print("=" * 64)
    print(" VaultMart vuln lab running at http://127.0.0.1:5000")
    print(f" SQLite database: {DB_PATH}")
    print("=" * 64)
    app.run(host="127.0.0.1", port=5000, debug=True)
