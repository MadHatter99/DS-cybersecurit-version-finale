"""
crypto_utils.py — VERSION DURCIE
================================
Mêmes fonctionnalités que le lab vulnérable (AES-256-GCM pour les données de
carte, signatures SHA-256, certificat X.509 auto-signé) mais avec le mauvais
usage de la cryptographie corrigé.

CORRECTIONS DANS CE FICHIER
---------------------------
[FIX: KEY SEPARATION]  La clé AES, la clé MAC et la clé de session Flask sont
                       désormais trois clés indépendantes de 32 octets, chacune
                       avec le mode 0600.
[FIX: MAC]             Les signatures produit/facture utilisent maintenant
                       HMAC-SHA256 (hmac.new) au lieu de SHA-256(secret || message).
                       Cela supprime la faiblesse d'extension de longueur et
                       l'anti-modèle du « MAC à préfixe secret ».
[FIX: NONCE]           AES-GCM conserve un nonce aléatoire frais de 96 bits par
                       enregistrement et un AAD fixe liant les chiffrés à leur usage.

Note opérationnelle restante (pas un bug de code) : les clés vivent encore sur
le même disque que la base. En production, elles appartiennent à un
KMS / HSM / gestionnaire de secrets, pas dans ./instance/keys.
"""

import base64
import hashlib
import hmac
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

CARD_AAD = b"vaultmart/card/v1"


# ---------------------------------------------------------------------------
# gestion des clés
# ---------------------------------------------------------------------------
def _ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def load_or_create_secret(filename: str) -> bytes:
    """Charge (ou crée) une clé aléatoire de 32 octets avec des permissions 0600."""
    _ensure_dir(KEY_DIR)
    path = os.path.join(KEY_DIR, filename)
    if os.path.exists(path):
        with open(path, "rb") as fh:
            data = fh.read()
        if len(data) == 32:
            return data
    data = secrets.token_bytes(32)
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)
    return data


# [FIX: KEY SEPARATION] une clé par usage, jamais réutilisée entre primitives.
AES_KEY = load_or_create_secret("aes.key")     # AES-256-GCM
MAC_KEY = load_or_create_secret("mac.key")     # signatures HMAC-SHA256
# La clé de session Flask est créée par app.py via load_or_create_secret("flask.key")


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def aes_encrypt(plaintext: str, aad: bytes = CARD_AAD) -> str:
    """Chiffre une chaîne UTF-8 -> base64(nonce || chiffré || tag)."""
    aes = AESGCM(AES_KEY)
    nonce = secrets.token_bytes(12)            # nonce aléatoire 96 bits
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(nonce + ct).decode("ascii")


def aes_decrypt(blob: str, aad: bytes = CARD_AAD) -> str:
    """Inverse aes_encrypt() ; lève InvalidTag si le chiffré a été modifié."""
    raw = base64.b64decode(blob)
    nonce, ct = raw[:12], raw[12:]
    aes = AESGCM(AES_KEY)
    return aes.decrypt(nonce, ct, aad).decode("utf-8")


def mask_card(pan: str) -> str:
    digits = "".join(ch for ch in pan if ch.isdigit())
    return "**** **** **** " + digits[-4:] if len(digits) >= 4 else "****"


# ---------------------------------------------------------------------------
# SHA-256 / HMAC-SHA256
# ---------------------------------------------------------------------------
def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sign_product(serial: str, name: str, price: float) -> str:
    """Sceau d'authenticité pour une ligne du catalogue.

    [FIX: MAC] HMAC-SHA256 sous une clé MAC dédiée. Contrairement au
    SHA-256(secret || message) de la version vulnérable, ceci n'est pas
    extensible en longueur et ne réutilise pas la clé AES.
    """
    message = f"{serial}|{name}|{price:.2f}".encode("utf-8")
    return hmac.new(MAC_KEY, message, hashlib.sha256).hexdigest()


def verify_product(serial: str, name: str, price: float, signature: str) -> bool:
    expected = sign_product(serial, name, price)
    return hmac.compare_digest(expected, signature or "")


def order_seal(order_id: int, user_id: int, total: float) -> str:
    """Sceau de facture : HMAC-SHA256 sur l'identité de la commande + le total."""
    message = f"order:{order_id}|user:{user_id}|total:{total:.2f}".encode("utf-8")
    return hmac.new(MAC_KEY, message, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# certificat X.509 auto-signé (signé SHA-256)
# ---------------------------------------------------------------------------
def generate_certificate() -> tuple[str, str]:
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
    blob = aes_encrypt("4111111111111111")
    print("ciphertext:", blob)
    print("plaintext :", aes_decrypt(blob))
    print("hmac      :", sign_product("VM-AUD-1001", "Test", 10.0))
    path, _ = generate_certificate()
    print("cert      :", path)
