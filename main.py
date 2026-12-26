import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Integer, DateTime, Text, Boolean
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from fastapi import Query

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./red_silver.db")
SECRET_KEY = os.getenv("RED_SILVER_SECRET", "DEV-ONLY-change-this-secret-before-release")
ALGORITHM = "HS256"
TOKEN_MINUTES = 60 * 24 * 7

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    password_hash: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_guest: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class RoomMessage(Base):
    __tablename__ = "room_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    room: Mapped[str] = mapped_column(String(32), index=True)
    username: Mapped[str] = mapped_column(String(24))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    reporter: Mapped[str] = mapped_column(String(24))
    target_username: Mapped[str] = mapped_column(String(24))
    reason: Mapped[str] = mapped_column(String(80))
    details: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
app = FastAPI(title="RED SILVER Community API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restrict to your app/web domains before production.
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ROOMS = {"technology", "art", "games", "books", "music", "learning"}

class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=24, pattern=r"^[a-zA-Z0-9_]+$")
    password: str = Field(min_length=10, max_length=128)

class LoginIn(BaseModel):
    username: str
    password: str

class MessageIn(BaseModel):
    room: str
    body: str = Field(min_length=1, max_length=500)

class ReportIn(BaseModel):
    target_username: str = Field(min_length=3, max_length=24)
    reason: str = Field(min_length=3, max_length=80)
    details: str = Field(default="", max_length=500)

def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def make_token(username: str, is_guest: bool):
    exp = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": username, "guest": is_guest, "exp": exp}, SECRET_KEY, algorithm=ALGORITHM)

def current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(db_session)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid session")
    except JWTError:
        raise HTTPException(status_code=401, detail="Session expired or invalid")
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=401, detail="Account not found")
    return user

@app.get("/")
def health():
    return {"name": "RED SILVER", "status": "online", "mode": "community"}

@app.post("/auth/register")
def register(data: RegisterIn, db: Session = Depends(db_session)):
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(username=data.username, password_hash=pwd_context.hash(data.password), is_guest=False)
    db.add(user)
    db.commit()
    return {"access_token": make_token(user.username, False), "token_type": "bearer", "username": user.username}

@app.post("/auth/login")
def login(data: LoginIn, db: Session = Depends(db_session)):
    user = db.query(User).filter(User.username == data.username, User.is_guest == False).first()
    if not user or not user.password_hash or not pwd_context.verify(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return {"access_token": make_token(user.username, False), "token_type": "bearer", "username": user.username}

@app.post("/auth/guest")
def guest(db: Session = Depends(db_session)):
    # Guest usernames are random and should not be used as identity verification.
    username = "Guest_" + secrets.token_hex(4)
    user = User(username=username, is_guest=True)
    db.add(user)
    db.commit()
    return {"access_token": make_token(username, True), "token_type": "bearer", "username": username,
            "notice": "Temporary guest session. Avoid sharing personal information."}

@app.get("/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "is_guest": user.is_guest}

@app.get("/rooms")
def rooms():
    return {"rooms": sorted(ROOMS)}

@app.get("/rooms/{room}/messages")
def room_messages(room: str, limit: int = Query(default=30, ge=1, le=100),
                  user: User = Depends(current_user), db: Session = Depends(db_session)):
    if room not in ROOMS:
        raise HTTPException(status_code=404, detail="Room not found")
    rows = db.query(RoomMessage).filter(RoomMessage.room == room).order_by(RoomMessage.id.desc()).limit(limit).all()
    return {"messages": [{"username": m.username, "body": m.body, "created_at": m.created_at.isoformat()}
                         for m in reversed(rows)]}

@app.post("/reports")
def report(data: ReportIn, user: User = Depends(current_user), db: Session = Depends(db_session)):
    db.add(Report(reporter=user.username, target_username=data.target_username,
                  reason=data.reason, details=data.details))
    db.commit()
    return {"status": "received", "message": "Thank you. The report has been submitted for review."}

@app.websocket("/ws/{room}")
async def room_socket(websocket: WebSocket, room: str, token: str):
    if room not in ROOMS:
        await websocket.close(code=1008)
        return
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            await websocket.close(code=1008)
            return
    except JWTError:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    try:
        while True:
            body = (await websocket.receive_text()).strip()
            if not body or len(body) > 500:
                await websocket.send_json({"error": "Message must be 1–500 characters"})
                continue
            # Basic safeguards; production requires stronger moderation/rate limits.
            lowered = body.lower()
            if any(term in lowered for term in ["password", "phone number", "home address"]):
                await websocket.send_json({"error": "Please do not share private information."})
                continue
            db = SessionLocal()
            try:
                db.add(RoomMessage(room=room, username=username, body=body))
                db.commit()
            finally:
                db.close()
            await websocket.send_json({"username": username, "body": body,
                                       "created_at": datetime.now(timezone.utc).isoformat()})
    except WebSocketDisconnect:
        pass
