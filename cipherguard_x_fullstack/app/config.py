import os
from dotenv import load_dotenv
load_dotenv()
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"
KEYS_DIR = BASE_DIR / "keys"
STORAGE_DIR.mkdir(exist_ok=True)
KEYS_DIR.mkdir(exist_ok=True)

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'cipherguard.db').as_posix()}")
JWT_SECRET = os.getenv("JWT_SECRET", "INSECURE-LOCAL-DEV-SECRET-CHANGE-ME")
AUDIT_HMAC_KEY = os.getenv("AUDIT_HMAC_KEY", "INSECURE-LOCAL-AUDIT-KEY-CHANGE-ME").encode()
ACCESS_TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "60"))
