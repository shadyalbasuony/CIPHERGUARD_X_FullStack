import base64, hashlib, hmac, json, secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
import jwt
from pwdlib import PasswordHash
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import KEYS_DIR, JWT_SECRET, ACCESS_TOKEN_MINUTES, AUDIT_HMAC_KEY

password_hasher = PasswordHash.recommended()
ALLOWED_ROLES = {"admin", "investigator", "auditor", "viewer"}

def hash_password(password: str) -> str:
    return password_hasher.hash(password)

def verify_password(password: str, encoded: str) -> bool:
    return password_hasher.verify(password, encoded)

def create_access_token(user_id: int, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "role": role, "iat": now, "exp": now + timedelta(minutes=ACCESS_TOKEN_MINUTES)}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def load_or_create_rsa_keys():
    private_path = KEYS_DIR / "evidence_rsa_private.pem"
    public_path = KEYS_DIR / "evidence_rsa_public.pem"
    if private_path.exists() and public_path.exists():
        private = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
        public = serialization.load_pem_public_key(public_path.read_bytes())
        return private, public
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_path.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    public = private.public_key()
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    try:
        private_path.chmod(0o600)
    except OSError:
        pass
    return private, public

def encrypt_evidence(data: bytes, public_key):
    aes_key = AESGCM.generate_key(bit_length=256)
    iv = secrets.token_bytes(12)
    ciphertext = AESGCM(aes_key).encrypt(iv, data, None)
    wrapped = public_key.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    digest = hashlib.sha256(data).hexdigest()
    return ciphertext, iv, wrapped, digest

def decrypt_evidence(ciphertext: bytes, iv: bytes, wrapped_key: bytes, private_key):
    aes_key = private_key.decrypt(wrapped_key, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(), label=None))
    return AESGCM(aes_key).decrypt(iv, ciphertext, None)

def sign_digest(digest_hex: str, private_key) -> bytes:
    return private_key.sign(bytes.fromhex(digest_hex), padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())

def verify_signature(digest_hex: str, signature: bytes, public_key) -> bool:
    try:
        public_key.verify(signature, bytes.fromhex(digest_hex), padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())
        return True
    except Exception:
        return False

def audit_mac(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(AUDIT_HMAC_KEY, canonical, hashlib.sha256).hexdigest()

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")

def unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)
