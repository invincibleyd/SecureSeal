# security.py
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import base64

KEY_DIR = os.path.join(os.path.dirname(__file__), "keys")
FERNET_KEY_FILE = os.path.join(KEY_DIR, "fernet.key")
RSA_PRIVATE_FILE = os.path.join(KEY_DIR, "rsa_private.pem")
RSA_PUBLIC_FILE = os.path.join(KEY_DIR, "rsa_public.pem")

def ensure_keys():
    os.makedirs(KEY_DIR, exist_ok=True)
    # Fernet key
    if not os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, "wb") as f:
            f.write(Fernet.generate_key() if False else Fernet.generate_key())  # explicit
    # RSA key pair
    if not os.path.exists(RSA_PRIVATE_FILE) or not os.path.exists(RSA_PUBLIC_FILE):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        # private
        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(RSA_PRIVATE_FILE, "wb") as f:
            f.write(pem_priv)
        # public
        pub = private_key.public_key()
        pem_pub = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(RSA_PUBLIC_FILE, "wb") as f:
            f.write(pem_pub)

def load_fernet():
    ensure_keys()
    with open(FERNET_KEY_FILE, "rb") as f:
        key = f.read()
    return Fernet(key)

def load_private_key():
    ensure_keys()
    with open(RSA_PRIVATE_FILE, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_public_key():
    ensure_keys()
    with open(RSA_PUBLIC_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())

# Signing: sign plaintext bytes -> base64 signature (str)
def sign_bytes(plaintext_bytes):
    priv = load_private_key()
    sig = priv.sign(
        plaintext_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    return base64.b64encode(sig).decode('ascii')

# Verify: signature (base64 str), plaintext bytes -> True/False
def verify_signature(signature_b64, plaintext_bytes):
    pub = load_public_key()
    sig = base64.b64decode(signature_b64)
    try:
        pub.verify(
            sig,
            plaintext_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# Encrypt/decrypt using Fernet
def encrypt_bytes(b: bytes) -> bytes:
    f = load_fernet()
    return f.encrypt(b)  # returns bytes

def decrypt_bytes(token: bytes) -> bytes:
    f = load_fernet()
    return f.decrypt(token)
