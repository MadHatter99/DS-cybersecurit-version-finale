"""
database.py
===========
SQLite schema + seed data for VaultMart.

Run directly to (re)build the database:
    python3 database.py          # creates the DB only if missing
    python3 database.py --reset  # deletes and rebuilds everything

Tables
------
users        account records.  PASSWORDS ARE PLAINTEXT BY DESIGN (lab).
products     catalogue + a SHA-256 "authenticity signature" per row.
orders       one row per checkout.  card_ciphertext is AES-256-GCM output.
order_items  line items belonging to an order.
reviews      product reviews -- rendered unescaped (stored XSS, on purpose).
audit_log    naive activity log shown in the admin panel.
"""

import os
import sqlite3
import sys
from datetime import datetime, timedelta

from crypto_utils import aes_encrypt, mask_card, sign_product

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "instance", "vaultmart.db")


def get_db() -> sqlite3.Connection:
    """Open a connection with row access by column name."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE,
    password     TEXT NOT NULL,                 -- PLAINTEXT (intentional)
    email        TEXT,
    role         TEXT NOT NULL DEFAULT 'user',  -- 'user' | 'admin'
    bio          TEXT DEFAULT '',
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL,
    price        REAL NOT NULL,
    stock        INTEGER NOT NULL DEFAULT 0,
    category     TEXT NOT NULL,
    image        TEXT NOT NULL,
    serial       TEXT NOT NULL UNIQUE,
    signature    TEXT NOT NULL                  -- SHA-256 authenticity seal
);

CREATE TABLE IF NOT EXISTS orders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL,
    total           REAL NOT NULL,
    status          TEXT NOT NULL DEFAULT 'paid',
    full_name       TEXT NOT NULL,
    address         TEXT NOT NULL,
    card_last4      TEXT NOT NULL,
    card_ciphertext TEXT NOT NULL,             -- AES-256-GCM(nonce|ct|tag)
    note            TEXT DEFAULT '',
    created_at      TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users (id)
);

CREATE TABLE IF NOT EXISTS order_items (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id   INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    name       TEXT NOT NULL,
    qty        INTEGER NOT NULL,
    price      REAL NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders (id),
    FOREIGN KEY (product_id) REFERENCES products (id)
);

CREATE TABLE IF NOT EXISTS reviews (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    user_id    INTEGER NOT NULL,
    username   TEXT NOT NULL,
    content    TEXT NOT NULL,                  -- rendered with |safe -> XSS
    rating     INTEGER NOT NULL DEFAULT 5,
    created_at TEXT NOT NULL,
    FOREIGN KEY (product_id) REFERENCES products (id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
"""

# id, username, password, email, role, bio
USERS = [
    (1, "admin", "Admin@123",   "admin@vaultmart.local", "admin", "Store owner. I can see everything."),
    (2, "alice", "alice123",    "alice@example.com",     "user",  "Coffee, keyboards and clean desks."),
    (3, "bob",   "bob123",      "bob@example.com",       "user",  "Audio nerd. Ask me about impedance."),
    (4, "carol", "carol123",    "carol@example.com",     "user",  "Remote worker since 2019."),
    (5, "dave",  "dave123",     "dave@example.com",      "user",  "New here, be nice."),
]

# name, description, price, stock, category, image, serial
PRODUCTS = [
    ("Aurora Wireless Headphones",
     "Over-ear ANC headphones with 40 h battery, memory-foam cups and a low-latency dongle for calls.",
     249.00, 18, "Audio", "headphones.svg", "VM-AUD-1001"),
    ("Kestrel Mechanical Keyboard",
     "75% hot-swappable board, gasket mount, tactile brown switches and per-key RGB.",
     139.00, 24, "Input", "keyboard.svg", "VM-INP-1002"),
    ("Nimbus Ergonomic Mouse",
     "Vertical 4000 DPI mouse with silent switches and a 70-day rechargeable battery.",
     69.00, 41, "Input", "mouse.svg", "VM-INP-1003"),
    ("Studio 27\" 4K Monitor",
     "27-inch IPS panel, 99% sRGB, USB-C 90 W power delivery and a built-in KVM.",
     429.00, 7, "Displays", "monitor.svg", "VM-DSP-1004"),
    ("Pulse Mini Speaker",
     "Pocket Bluetooth 5.3 speaker, IP67, 12 h playtime, surprisingly loud.",
     59.00, 63, "Audio", "speaker.svg", "VM-AUD-1005"),
    ("ClearView 4K Webcam",
     "Sony sensor, auto-framing, dual noise-cancelling mics and a physical privacy shutter.",
     119.00, 15, "Video", "webcam.svg", "VM-VID-1006"),
    ("Anchor 8-in-1 USB-C Hub",
     "HDMI 4K60, 100 W pass-through, SD reader, gigabit ethernet and three USB-A ports.",
     79.00, 38, "Accessories", "hub.svg", "VM-ACC-1007"),
    ("Lift Aluminum Laptop Stand",
     "CNC-milled aluminium, six height positions, folds flat for travel.",
     49.00, 52, "Accessories", "stand.svg", "VM-ACC-1008"),
    ("Vault Mart Pro Backpack",
     "25 L water-resistant commuter pack with a padded 16-inch laptop sleeve and USB pass-through.",
     99.00, 21, "Bags", "backpack.svg", "VM-BAG-1009"),
    ("Orbit Desk Lamp",
     "Warm-to-cool LED bar with touch dimming, USB-A charging port and a matte black finish.",
     45.00, 30, "Accessories", "lamp.svg", "VM-ACC-1010"),
]

# product_id, user_id, username, content, rating, days_ago
REVIEWS = [
    (1, 2, "alice", "Genuinely the best ANC I have used under $300. The cups do not get hot.", 5, 12),
    (1, 3, "bob",   "Bass is tight, mids are clean. Firmware update fixed the mic hiss for me.", 4, 9),
    (2, 4, "carol", "Typed on it for a month. Gasket mount really softens the bottom-out. <b>Recommended</b>.", 5, 7),
    (2, 5, "dave",  "Shipped fast. Keycaps are a little slippery but fine at this price.", 4, 3),
    (4, 3, "bob",   "USB-C charging + KVM means one cable for the work laptop and the desktop. Love it.", 5, 15),
    (5, 2, "alice", "Took it to the beach, survived sand and a splash. Ridiculous value.", 5, 5),
    (7, 4, "carol", "Ethernet on a hub is underrated. Runs cool, no dropouts.", 4, 2),
]


def _now(days_ago: int = 0) -> str:
    return (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


def init_db(reset: bool = False) -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    if reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    fresh = not os.path.exists(DB_PATH)
    conn = get_db()
    conn.executescript(SCHEMA)

    if not fresh:
        conn.close()
        return

    # --- users -------------------------------------------------------------
    for uid, username, password, email, role, bio in USERS:
        conn.execute(
            "INSERT INTO users (id, username, password, email, role, bio, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (uid, username, password, email, role, bio, _now(60 - uid * 3)),
        )

    # --- products ----------------------------------------------------------
    for name, desc, price, stock, category, image, serial in PRODUCTS:
        conn.execute(
            "INSERT INTO products (name, description, price, stock, category, image, serial, signature) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (name, desc, price, stock, category, image, serial,
             sign_product(serial, name, price)),
        )

    # --- demo orders (so IDOR has something to find) -----------------------
    demo_orders = [
        (2, 1, 2, "14 Rue des Fleurs, Casablanca", "4242424242424242", 12),
        (3, 2, 3, "88 Maple Avenue, Lisbon",       "5555555555554444", 6),
        (4, 4, 1, "5 Baker Street, London",        "4000056655665556", 2),
    ]
    for user_id, product_id, qty, address, pan, days_ago in demo_orders:
        product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
        total = round(product["price"] * qty, 2)
        cur = conn.execute(
            "INSERT INTO orders (user_id, total, status, full_name, address, card_last4, "
            "card_ciphertext, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (user_id, total, "delivered" if days_ago > 10 else "shipped",
             f"Customer {user_id}", address, pan[-4:], aes_encrypt(pan),
             "Leave with the concierge, please.", _now(days_ago)),
        )
        conn.execute(
            "INSERT INTO order_items (order_id, product_id, name, qty, price) VALUES (?, ?, ?, ?, ?)",
            (cur.lastrowid, product_id, product["name"], qty, product["price"]),
        )

    # --- reviews -----------------------------------------------------------
    for product_id, user_id, username, content, rating, days_ago in REVIEWS:
        conn.execute(
            "INSERT INTO reviews (product_id, user_id, username, content, rating, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (product_id, user_id, username, content, rating, _now(days_ago)),
        )

    # --- audit log ---------------------------------------------------------
    conn.execute(
        "INSERT INTO audit_log (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
        ("system", "database.seed", "Initial catalogue and demo accounts created.", _now()),
    )
    conn.commit()
    conn.close()


def log_action(actor: str, action: str, detail: str = "") -> None:
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_log (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
        (actor, action, detail, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    reset_flag = "--reset" in sys.argv
    init_db(reset=reset_flag)
    print(f"Database ready at {DB_PATH}")
    if reset_flag:
        print("Existing database was deleted and rebuilt.")
