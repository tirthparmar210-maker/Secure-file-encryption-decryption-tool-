import os
import base64
import sqlite3
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# --- CONFIGURATION CONSTANTS ---
KEY_LENGTH = 32        # 256-bit key
IV_LENGTH = 12         # 96-bit IV (Standard for AES-GCM)
SALT_LENGTH = 32       # 256-bit salt
ITERATIONS = 100_000   # PBKDF2 rounds

# Resolving path relative to script location safely
DB_PATH = Path(__file__).parent / "vault_history.db"

# --- DATACLASSES ---
@dataclass
class EncryptResult:
    encrypted_data: bytes
    iv: bytes
    salt: bytes
    tag: bytes
    algorithm: str
    original_size: int
    encrypted_size: int
    
    def iv_b64(self) -> str: return base64.b64encode(self.iv).decode()
    def salt_b64(self) -> str: return base64.b64encode(self.salt).decode()
    def tag_b64(self) -> str: return base64.b64encode(self.tag).decode()
    def data_b64(self) -> str: return base64.b64encode(self.encrypted_data).decode()

@dataclass
class DecryptResult:
    decrypted_data: bytes
    size: int

@dataclass
class OperationRecord:
    id: int
    type: Literal['encrypt', 'decrypt']
    file_name: str
    file_size: int
    algorithm: str
    status: Literal['success', 'failed']
    created_at: str

# --- CRYPTOGRAPHY FUNCTIONS ---
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), 
        length=KEY_LENGTH,
        salt=salt, 
        iterations=ITERATIONS
    )
    return kdf.derive(password.encode("utf-8"))

def encrypt_bytes(data: bytes, password: str) -> EncryptResult:
    salt = os.urandom(SALT_LENGTH)
    iv = os.urandom(IV_LENGTH)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    
    ciphertext_with_tag = aesgcm.encrypt(iv, data, None)
    ciphertext, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
    
    return EncryptResult(
        ciphertext, iv, salt, tag, "AES-256-GCM",
        len(data), len(ciphertext)
    )

def decrypt_bytes(encrypted_data: bytes, iv: bytes, salt: bytes, tag: bytes, password: str) -> DecryptResult:
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    try:
        # Recombine ciphertext and tag as cryptography package expects them together
        plaintext = aesgcm.decrypt(iv, encrypted_data + tag, None)
    except Exception:
        raise ValueError("Decryption failed — wrong password or corrupted data.")
    return DecryptResult(plaintext, len(plaintext))

def b64_to_bytes(s: str) -> bytes:
    return base64.b64decode(s)

# --- DATABASE FUNCTIONS ---
def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS operations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL CHECK(type IN ('encrypt','decrypt')),
            file_name TEXT NOT NULL,
            file_size INTEGER NOT NULL DEFAULT 0,
            algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
            status TEXT NOT NULL DEFAULT 'success' CHECK(status IN ('success','failed')),
            created_at TEXT NOT NULL)""")

def log_operation(op_type: Literal['encrypt', 'decrypt'], file_name: str, file_size: int, status: Literal['success', 'failed'], algorithm: str = "AES-256-GCM") -> int:
    with sqlite3.connect(DB_PATH) as c:
        cur = c.execute(
            "INSERT INTO operations (type,file_name,file_size,algorithm,status,created_at)"
            " VALUES (?,?,?,?,?,?)",
            (op_type, file_name, file_size, algorithm, status,
             datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")))
        return cur.lastrowid

def get_history(limit: int = 100):
    with sqlite3.connect(DB_PATH) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM operations ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [OperationRecord(**dict(r)) for r in rows]

def delete_record(record_id: int) -> bool:
    with sqlite3.connect(DB_PATH) as c:
        return c.execute("DELETE FROM operations WHERE id=?", (record_id,)).rowcount > 0

def get_stats() -> dict:
    with sqlite3.connect(DB_PATH) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM operations").fetchall()
        total = len(rows)
        return {
            "total_operations": total,
            "total_encryptions": sum(1 for r in rows if r["type"] == "encrypt"),
            "total_decryptions": sum(1 for r in rows if r["type"] == "decrypt"),
            "total_bytes_processed": sum(r["file_size"] for r in rows if r["status"] == "success"),
            "success_rate": round(sum(1 for r in rows if r["status"]=="success") / total * 100, 1) if total else 100.0
        }

def fmt_bytes(n: int) -> str:
    if n <= 0:
        return "0.0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

# --- MAIN EXECUTION ---
if __name__ == "__main__":
    # 1. Initialize Database
    init_db()
    
    print("--- 1. Testing Cryptography Engine ---")
    secret_msg = b"Hello, World! This is a secure message."
    password = "SuperSecretPassword123"

    # Encrypt
    encrypted_res = encrypt_bytes(secret_msg, password) 
    print(f"Encrypted (B64): {encrypted_res.data_b64()}") 
    print(f"Tag (B64): {encrypted_res.tag_b64()}") 
    
    # Decrypt 
    decrypted_res = decrypt_bytes(
        encrypted_res.encrypted_data, 
        encrypted_res.iv, 
        encrypted_res.salt, 
        encrypted_res.tag, 
        password
    ) 
    print(f"Decrypted Msg: {decrypted_res.decrypted_data.decode()}\n") 

    print("--- 2. Testing Database Logger ---")
    # Log sample operations 
    log_operation("encrypt", "sensitive_data.txt", 2048500, "success") 
    log_operation("decrypt", "backup.zip", 0, "failed") 
    
    # Get stats and history 
    stats = get_stats() 
    history = get_history(5) 
    
    print("--- Database Stats ---") 
    print(f"Total Ops: {stats['total_operations']}") 
    print(f"Bytes Processed: {fmt_bytes(stats['total_bytes_processed'])}") 
    print(f"Success Rate: {stats['success_rate']}%") 
    
    print("\n--- History Log ---") 
    for record in history: 
        print(f"[{record.created_at}] {record.type.upper()} | {record.file_name} | Status: {record.status}")
