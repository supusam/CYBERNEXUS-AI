"""SQLite-backed identity, short-lived signed sessions, and maker/checker roles."""
import base64, hashlib, hmac, json, os, sqlite3, time
from pathlib import Path
from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field
from .config import get_settings

router = APIRouter(prefix="/auth", tags=["authentication"])
settings = get_settings()

def _db():
    Path(settings.audit_dir).mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(Path(settings.audit_dir) / "identity.sqlite3")
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
      password_salt BLOB NOT NULL, password_hash BLOB NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('maker','approver','admin')),
      active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)""")
    conn.commit()
    if settings.bootstrap_admin_username and settings.bootstrap_admin_password:
        row = conn.execute("SELECT 1 FROM users WHERE username=?", (settings.bootstrap_admin_username,)).fetchone()
        if not row:
            _insert_user(conn, settings.bootstrap_admin_username, settings.bootstrap_admin_password, "admin")
    return conn

def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)

def _insert_user(conn, username: str, password: str, role: str):
    salt=os.urandom(16)
    user_id=hashlib.sha256((username + str(time.time_ns())).encode()).hexdigest()[:32]
    conn.execute("INSERT INTO users VALUES(?,?,?,?,?,1,?)",
      (user_id, username, salt, _derive(password,salt), role, int(time.time())))
    conn.commit()

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _token(user: dict) -> str:
    if not settings.auth_secret:
        raise HTTPException(503, "AUTH_SECRET must be configured before authentication is enabled")
    payload=_b64(json.dumps({"sub":user["user_id"],"username":user["username"],"role":user["role"],"exp":int(time.time())+settings.auth_token_ttl_seconds},separators=(",",":")).encode())
    sig=_b64(hmac.new(settings.auth_secret.encode(),payload.encode(),hashlib.sha256).digest())
    return payload+"."+sig

def current_user(authorization: str | None) -> dict:
    if not settings.auth_secret:
        raise HTTPException(503, "Authentication is not configured. Set AUTH_SECRET and bootstrap credentials.")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer access token required")
    try:
        payload, signature=authorization[7:].split(".",1)
        expected=_b64(hmac.new(settings.auth_secret.encode(),payload.encode(),hashlib.sha256).digest())
        if not hmac.compare_digest(signature,expected):
            raise ValueError("signature")
        raw=base64.urlsafe_b64decode(payload+"="*((4-len(payload)%4)%4))
        claims=json.loads(raw)
        if int(claims["exp"]) < int(time.time()):
            raise ValueError("expired")
        conn=_db()
        row=conn.execute("SELECT user_id,username,role,active FROM users WHERE user_id=?", (claims["sub"],)).fetchone()
        conn.close()
        if not row or not row["active"] or row["username"] != claims["username"] or row["role"] != claims["role"]:
            raise ValueError("inactive")
        return dict(row)
    except Exception as exc:
        raise HTTPException(401, "Invalid or expired access token") from exc

def require_roles(user: dict, *roles: str):
    if user["role"] not in roles:
        raise HTTPException(403, "Your authenticated role is not permitted to perform this action")

class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=12, max_length=256)

class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern="^(maker|approver|admin)$")

@router.post("/login")
def login(request: LoginRequest):
    conn=_db()
    row=conn.execute("SELECT * FROM users WHERE username=? AND active=1", (request.username,)).fetchone()
    conn.close()
    if not row or not hmac.compare_digest(_derive(request.password, row["password_salt"]), row["password_hash"]):
        raise HTTPException(401, "Invalid username or password")
    user={"user_id":row["user_id"],"username":row["username"],"role":row["role"]}
    return {"access_token":_token(user),"token_type":"bearer","expires_in":settings.auth_token_ttl_seconds,"user":user}

@router.post("/users", status_code=201)
def create_user(request: UserCreate, authorization: str | None = Header(default=None)):
    actor=current_user(authorization)
    require_roles(actor,"admin")
    conn=_db()
    try:
        _insert_user(conn,request.username,request.password,request.role)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409,"Username already exists") from exc
    finally:
        conn.close()
    return {"created":True,"username":request.username,"role":request.role}
