"""
crypto_utils.py
===============
All cryptography used by VaultMart lives here so it is easy to audit.

WHAT IS USED
------------
1. AES-256-GCM  (cryptography.hazmat.primitives.ciphers.aead.AESGCM)
   - Used to encrypt the full payment card number ("PAN") before it is
     written to SQLite.  A 96-bit random nonce is generated for every
     encryption, the 128-bit GCM authentication tag is appended by the
     library, and the whole blob is base64-encoded for storage.
   - AAD (additional authenticated data) is a fixed context string so a
     ciphertext from one table cannot be silently replayed in another.

2. SHA-256 (hashlib + cryptography.hazmat.primitives.hashes)
   - Used for the "product authenticity signature": a deterministic digest
     over (serial|name|price|secret).  This is a toy MAC, NOT a real
     signature scheme -- see the warning in sign_product().
   - Used for the X.509 certificate fingerprint (SHA-256 over the DER).
   - Used for the invoice seal shown on every order.

3. X.509 self-signed certificate + RSA-2048 key (cryptography.x509)
   - Generated once into instance/certs/ and displayed in the admin panel.
   - This is the "cert" part of the request.  It is a real, parseable
     certificate; it is simply not used to terminate TLS here.

SECURITY NOTE (educational)
---------------------------
This project is a deliberately vulnerable lab.  The keys are stored on disk
next to the database, the MAC secret is a static application secret, and
passwords are stored in plaintext by design.  None of that is acceptable in
production -- the point is to have a realistic-looking crypto layer that you
can then attack / discuss.
"""

import base64
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(BASE_DIR, "instance", "keys")
CERT_DIR = os.path.join(BASE_DIR, "instance", "certs")

CERT_PATH = os.path.join(CERT_DIR, "vaultmart.crt")
KEY_PATH = os.path.join(CERT_DIR, "vaultmart.key")

# Fixed AAD binding a ciphertext to "payment card" use.
CARD_AAD = b"vaultmart/card/v1"


# ---------------------------------------------------------------------------
# key management
# ---------------------------------------------------------------------------
def _ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def load_or_create_secret(filename: str = "app_secret.key") -> bytes:
    """Return a 32-byte secret, creating it on first run.

    The secret is used as the AES-256-GCM key *and* as the HMAC-ish key for
    the product signature.  Reusing one key for two purposes is itself a
    design smell -- in production you would use a KMS / separate keys.
    """
    _ensure_dir(KEY_DIR)
    path = os.path.join(KEY_DIR, filename)
    if os.path.exists(path):
        with open(path, "rb") as fh:
            return fh.read()
    data = secrets.token_bytes(32)          # 256-bit key
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)
    return data


APP_SECRET = load_or_create_secret()        # 32 bytes, AES-256 + signature key


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def aes_encrypt(plaintext: str, aad: bytes = CARD_AAD) -> str:
    """Encrypt a UTF-8 string and return base64(nonce || ciphertext||tag)."""
    aes = AESGCM(APP_SECRET)
    nonce = secrets.token_bytes(12)         # 96-bit nonce, never reused
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(nonce + ct).decode("ascii")


def aes_decrypt(blob: str, aad: bytes = CARD_AAD) -> str:
    """Reverse aes_encrypt(). Raises InvalidTag on tampering."""
    raw = base64.b64decode(blob)
    nonce, ct = raw[:12], raw[12:]
    aes = AESGCM(APP_SECRET)
    return aes.decrypt(nonce, ct, aad).decode("utf-8")


def mask_card(pan: str) -> str:
    """Return a PCI-style masked PAN: **** **** **** 1234."""
    digits = "".join(ch for ch in pan if ch.isdigit())
    return "**** **** **** " + digits[-4:] if len(digits) >= 4 else "****"


# ---------------------------------------------------------------------------
# SHA-256 helpers
# ---------------------------------------------------------------------------
def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sign_product(serial: str, name: str, price: float) -> str:
    """Toy product authenticity "signature".

    NOTE: this is SHA-256(secret || message), i.e. a home-made MAC.  It is
    vulnerable to length-extension in general and, because the secret is on
    disk, offers no real authenticity.  It exists so the UI can show a
    "signature verified" badge and so you can discuss why a proper HMAC or
    Ed25519 signature should be used instead.
    """
    message = f"{serial}|{name}|{price:.2f}"
    return sha256_hex(APP_SECRET + message.encode("utf-8"))


def verify_product(serial: str, name: str, price: float, signature: str) -> bool:
    return secrets.compare_digest(sign_product(serial, name, price), signature)


def order_seal(order_id: int, user_id: int, total: float) -> str:
    """Deterministic SHA-256 'seal' stamped on invoices."""
    return sha256_hex(f"order:{order_id}|user:{user_id}|total:{total:.2f}|{APP_SECRET.hex()}")


# ---------------------------------------------------------------------------
# self-signed X.509 certificate
# ---------------------------------------------------------------------------
def generate_certificate() -> tuple[str, str]:
    """Create a self-signed RSA-2048 certificate if one does not exist.

    Returns (cert_path, key_path).  The certificate uses SHA-256 as its
    signature digest, which is what the admin "Certificate" page reports.
    """
    _ensure_dir(CERT_DIR)
    if os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH):
        return CERT_PATH, KEY_PATH

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MA"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Casablanca"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VaultMart Labs"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security Training"),
        x509.NameAttribute(NameOID.COMMON_NAME, "vaultmart.local"),
    ])

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("vaultmart.local")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    with open(CERT_PATH, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(KEY_PATH, "wb") as fh:
        fh.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    os.chmod(KEY_PATH, 0o600)
    return CERT_PATH, KEY_PATH


def certificate_info() -> dict:
    """Parse the generated certificate into a dict for the admin UI."""
    generate_certificate()
    with open(CERT_PATH, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())

    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "X"),
        "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "sig_algorithm": "sha256WithRSAEncryption",
        "key_size": "RSA 2048",
        "fingerprint": ":".join(fingerprint[i:i + 2] for i in range(0, len(fingerprint), 2)).upper(),
        "pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
    }


if __name__ == "__main__":
    # Manual sanity check: python3 crypto_utils.py
    blob = aes_encrypt("4111111111111111")
    print("ciphertext:", blob)
    print("plaintext :", aes_decrypt(blob))
    print("sha256    :", sha256_hex("hello"))
    path, _ = generate_certificate()
    print("cert      :", path)
