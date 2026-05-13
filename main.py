from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from pydantic import BaseModel
from datetime import datetime, timedelta
from jose import JWTError, jwt
from passlib.context import CryptContext
from typing import List

# ---------- БД ----------
SQLALCHEMY_DATABASE_URL = "sqlite:///./tasks.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# ---------- МОДЕЛИ ----------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)

class Task(Base):
    __tablename__ = "tasks"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(String)
    priority = Column(Integer)

Base.metadata.create_all(bind=engine)

# ---------- PYDANTIC ----------
class UserCreate(BaseModel):
    username: str
    password: str

class UserOut(BaseModel):
    id: int
    username: str

class TaskCreate(BaseModel):
    title: str
    description: str
    priority: int

class TaskOut(BaseModel):
    id: int
    title: str
    description: str
    priority: int

class LoginRequest(BaseModel):
    username: str
    password: str

# ---------- АУТЕНТИФИКАЦИЯ ----------
SECRET_KEY = "my-secret-key-123"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def authenticate_user(username: str, password: str):
    db = SessionLocal()
    user = db.query(User).filter(User.username == username).first()
    db.close()
    if not user or not verify_password(password, user.hashed_password):
        return None
    return user

def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    db = SessionLocal()
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        user = db.query(User).filter(User.username == username).first()
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    finally:
        db.close()

# ---------- FASTAPI ----------
app = FastAPI()

@app.post("/register", response_model=UserOut)
def register(user: UserCreate):
    db = SessionLocal()
    existing = db.query(User).filter(User.username == user.username).first()
    if existing:
        db.close()
        raise HTTPException(status_code=400, detail="Username already exists")
    
    hashed = get_password_hash(user.password)
    db_user = User(username=user.username, hashed_password=hashed)
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    db.close()
    return db_user

@app.post("/login")
def login(form: LoginRequest):
    user = authenticate_user(form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(data={"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

@app.post("/tasks", response_model=TaskOut)
def create_task(task: TaskCreate, current_user=Depends(get_current_user)):
    db = SessionLocal()
    db_task = Task(title=task.title, description=task.description, priority=task.priority)
    db.add(db_task)
    db.commit()
    db.refresh(db_task)
    db.close()
    return db_task

@app.get("/tasks", response_model=List[TaskOut])
def get_tasks(current_user=Depends(get_current_user)):
    db = SessionLocal()
    tasks = db.query(Task).all()
    db.close()
    return tasks

@app.delete("/tasks/{task_id}")
def delete_task(task_id: int, current_user=Depends(get_current_user)):
    db = SessionLocal()
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        db.close()
        raise HTTPException(status_code=404, detail="Task not found")
    db.delete(task)
    db.commit()
    db.close()
    return {"message": "Task deleted"}

@app.post("/auto-assign/{task_id}")
def auto_assign(task_id: int, current_user=Depends(get_current_user)):
    db = SessionLocal()
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        db.close()
        raise HTTPException(status_code=404, detail="Task not found")
    
    if task.priority < 4:
        db.close()
        return {"message": f"Priority {task.priority} < 4, auto-assign only for 4 or 5"}
    
    employees = db.query(User).filter(User.id != current_user.id).all()
    if not employees:
        db.close()
        return {"message": "No other users available"}
    
    employee = employees[0]
    task.user_id = employee.id
    db.commit()
    db.close()
    return {"message": f"Task {task_id} assigned to {employee.username}"}