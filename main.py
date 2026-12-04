"""Sodda parollar menejeri API'si.

Ishga tushirish:
    pip install fastapi uvicorn cryptography
    uvicorn main:app --reload
"""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import string
import time
from contextlib import closing

from cryptography.fernet import Fernet, InvalidToken
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DB_PATH = os.getenv("VAULT_DB", "vault.db")
SESSION_TTL = 15 * 60  # soniya

app = FastAPI(title="Sodda Parollar Menejeri")
sessions: dict[str, tuple[bytes, float]] = {}  # token -> (fernet kaliti, tugash vaqti)


# ---------- Ma'lumotlar bazasi ----------
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


with closing(db()) as c:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB);
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site TEXT NOT NULL,
            username TEXT NOT NULL,
            password BLOB NOT NULL,
            notes TEXT DEFAULT '',
            created REAL NOT NULL
        );
        """
    )
    c.commit()


# ---------- Kriptografiya ----------
def derive(master: str, salt: bytes) -> tuple[bytes, bytes]:
    """Master paroldan (shifrlash kaliti, tekshiruv xeshi) juftligini oladi."""
    raw = hashlib.scrypt(
        master.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=64
    )
    key = base64.urlsafe_b64encode(raw[:32])
    verifier = hashlib.sha256(raw[32:]).digest()
    return key, verifier


def get_meta(conn, k):
    row = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return row["v"] if row else None


def current_key(authorization: str = Header(default="")) -> bytes:
    token = authorization.removeprefix("Bearer ").strip()
    entry = sessions.get(token)
    if not entry or entry[1] < time.time():
        sessions.pop(token, None)
        raise HTTPException(401, "Sessiya yaroqsiz yoki muddati tugagan. /unlock qiling.")
    return entry[0]


# ---------- Sxemalar ----------
class Master(BaseModel):
    master_password: str = Field(min_length=10)


class AccountIn(BaseModel):
    site: str
    username: str
    password: str
    notes: str = ""


# ---------- Autentifikatsiya ----------
@app.post("/setup", status_code=201)
def setup(body: Master):
    with closing(db()) as conn:
        if get_meta(conn, "salt"):
            raise HTTPException(409, "Omborxona allaqachon yaratilgan.")
        salt = os.urandom(16)
        _, verifier = derive(body.master_password, salt)
        conn.execute("INSERT INTO meta VALUES ('salt', ?), ('verifier', ?)", (salt, verifier))
        conn.commit()
    return {"detail": "Omborxona yaratildi."}


@app.post("/unlock")
def unlock(body: Master):
    with closing(db()) as conn:
        salt, stored = get_meta(conn, "salt"), get_meta(conn, "verifier")
    if not salt:
        raise HTTPException(404, "Avval /setup qiling.")
    key, verifier = derive(body.master_password, salt)
    if not hmac.compare_digest(verifier, stored):
        raise HTTPException(401, "Master parol noto'g'ri.")
    token = secrets.token_urlsafe(32)
    sessions[token] = (key, time.time() + SESSION_TTL)
    return {"token": token, "expires_in": SESSION_TTL}


@app.post("/lock")
def lock(authorization: str = Header(default="")):
    sessions.pop(authorization.removeprefix("Bearer ").strip(), None)
    return {"detail": "Qulflandi."}


# ---------- Akkauntlar CRUD ----------
@app.post("/accounts", status_code=201)
def create_account(body: AccountIn, key: bytes = Depends(current_key)):
    enc = Fernet(key).encrypt(body.password.encode())
    with closing(db()) as conn:
        cur = conn.execute(
            "INSERT INTO accounts (site, username, password, notes, created) VALUES (?,?,?,?,?)",
            (body.site, body.username, enc, body.notes, time.time()),
        )
        conn.commit()
    return {"id": cur.lastrowid}


@app.get("/accounts")
def list_accounts(q: str = "", key: bytes = Depends(current_key)):
    """Ro'yxatda parollar qaytarilmaydi."""
    with closing(db()) as conn:
        rows = conn.execute(
            "SELECT id, site, username, notes FROM accounts WHERE site LIKE ? OR username LIKE ? ORDER BY site",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/accounts/{account_id}")
def get_account(account_id: int, key: bytes = Depends(current_key)):
    with closing(db()) as conn:
        row = conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Topilmadi.")
    try:
        password = Fernet(key).decrypt(row["password"]).decode()
    except InvalidToken:
        raise HTTPException(500, "Shifrni ochib bo'lmadi.")
    return {"id": row["id"], "site": row["site"], "username": row["username"],
            "password": password, "notes": row["notes"]}


@app.put("/accounts/{account_id}")
def update_account(account_id: int, body: AccountIn, key: bytes = Depends(current_key)):
    enc = Fernet(key).encrypt(body.password.encode())
    with closing(db()) as conn:
        cur = conn.execute(
            "UPDATE accounts SET site=?, username=?, password=?, notes=? WHERE id=?",
            (body.site, body.username, enc, body.notes, account_id),
        )
        conn.commit()
    if not cur.rowcount:
        raise HTTPException(404, "Topilmadi.")
    return {"detail": "Yangilandi."}


@app.delete("/accounts/{account_id}", status_code=204)
def delete_account(account_id: int, key: bytes = Depends(current_key)):
    with closing(db()) as conn:
        cur = conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
        conn.commit()
    if not cur.rowcount:
        raise HTTPException(404, "Topilmadi.")


# ---------- Parol generatori ----------
@app.get("/generate")
def generate(length: int = 20, symbols: bool = True):
    length = max(8, min(length, 128))
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*-_=+?" if symbols else "")
    return {"password": "".join(secrets.choice(alphabet) for _ in range(length))}


# ---------- Veb-sayt ----------
BASE_DIR = Path(__file__).parent


@app.get("/status")
def status():
    with closing(db()) as conn:
        return {"initialized": get_meta(conn, "salt") is not None}


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")


app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
from fastapi.responses import FileResponse

@app.get("/style.css")
def serve_css():
    return FileResponse("static/style.css")