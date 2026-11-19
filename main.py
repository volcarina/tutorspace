from fastapi import FastAPI, HTTPException, Depends, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import (
    create_engine, Column, String, Boolean,
    DateTime, ForeignKey
)
from sqlalchemy.dialects.postgresql import UUID, ENUM as PGEnum
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.engine import URL
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid
import enum

from security import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    hash_password,
    verify_password,
    create_token,
    create_token_pair,
    decode_token,
)


# ==========================================
# 1. НАСТРОЙКА БАЗЫ ДАННЫХ
# ==========================================

DATABASE_URL = URL.create(
    drivername="postgresql+psycopg",
    username="postgres",
    password="1234567890",
    host="localhost",
    port=5432,
    database="tutorspace"
)

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


# ==========================================
# 2. ENUM
# ==========================================

class UserRole(enum.Enum):
    student = "student"
    tutor = "tutor"
    admin = "admin"


class RegisterRole(str, enum.Enum):
    student = "student"
    tutor = "tutor"


user_role_enum = PGEnum(
    UserRole,
    name="user_role",
    create_type=False
)


# ==========================================
# 3. МОДЕЛИ БАЗЫ ДАННЫХ
# ==========================================

class UserDB(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    full_name = Column(String, nullable=False)
    role = Column(user_role_enum, nullable=False)
    is_blocked = Column(Boolean, default=False)
    last_login_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True))
    updated_at = Column(DateTime(timezone=True))


class StudentDB(Base):
    __tablename__ = "students"

    id = Column(UUID(as_uuid=True), primary_key=True)
    user_id = Column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False
    )
    phone = Column(String)
    parent_name = Column(String)
    parent_phone = Column(String)
    created_at = Column(DateTime(timezone=True))


class TutorDB(Base):
    __tablename__ = "tutors"

    id = Column(UUID(as_uuid=True), primary_key=True)
    user_id = Column(
        UUID(as_uuid=True),
        ForeignKey("users.id"),
        unique=True,
        nullable=False
    )


class TemporarySlotDB(Base):
    __tablename__ = "temporary_slots"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    tutor_id = Column(
        UUID(as_uuid=True),
        ForeignKey("tutors.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    start_at = Column(DateTime(timezone=True), nullable=False)
    end_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True))


# ==========================================
# 4. PYDANTIC-СХЕМЫ
# ==========================================

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str
    role: RegisterRole = RegisterRole.student
    phone: Optional[str] = None
    parent_name: Optional[str] = None
    parent_phone: Optional[str] = None


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class AccessTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class CurrentUserResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_blocked: bool
    last_login_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class StudentCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str
    phone: Optional[str] = None
    parent_name: Optional[str] = None
    parent_phone: Optional[str] = None


class StudentResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    phone: Optional[str]
    parent_name: Optional[str]
    parent_phone: Optional[str]
    is_blocked: bool

    model_config = ConfigDict(from_attributes=True)


class TemporarySlotCreate(BaseModel):
    tutor_id: uuid.UUID
    start_at: datetime
    end_at: datetime


class TemporarySlotResponse(BaseModel):
    id: uuid.UUID
    tutor_id: uuid.UUID
    start_at: datetime
    end_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ==========================================
# 5. FASTAPI И ЗАВИСИМОСТИ (БД + JWT)
# ==========================================

app = FastAPI(title="TutorSpace API")
bearer_scheme = HTTPBearer(auto_error=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> UserDB:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header is missing",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(credentials.credentials, expected_type="access")
    try:
        user_id = uuid.UUID(payload["sub"])
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(UserDB).filter(UserDB.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is blocked",
        )

    return user


def require_roles(*allowed_roles: UserRole):
    def role_checker(current_user: UserDB = Depends(get_current_user)) -> UserDB:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user
    return role_checker


# ==========================================
# 6. АВТОРИЗАЦИЯ И РЕГИСТРАЦИЯ (BE-006)
# ==========================================

@app.post(
    "/api/v1/auth/register",
    response_model=TokenResponse,
    status_code=201,
    tags=["Auth"],
)
def register_user(
    data: RegisterRequest,
    db: Session = Depends(get_db),
):
    existing_user = (
        db.query(UserDB)
        .filter(UserDB.email == data.email)
        .first()
    )
    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    now = datetime.now(timezone.utc)
    user_role = UserRole(data.role.value)

    new_user = UserDB(
        id=uuid.uuid4(),
        email=data.email,
        password_hash=hash_password(data.password),
        full_name=data.full_name,
        role=user_role,
        is_blocked=False,
        last_login_at=now,
        created_at=now,
        updated_at=now,
    )

    try:
        db.add(new_user)
        db.flush()

        if user_role == UserRole.student:
            db.add(
                StudentDB(
                    id=uuid.uuid4(),
                    user_id=new_user.id,
                    phone=data.phone,
                    parent_name=data.parent_name,
                    parent_phone=data.parent_phone,
                    created_at=now,
                )
            )
        elif user_role == UserRole.tutor:
            db.add(
                TutorDB(
                    id=uuid.uuid4(),
                    user_id=new_user.id,
                )
            )

        db.commit()
        db.refresh(new_user)
    except Exception:
        db.rollback()
        raise

    return create_token_pair(str(new_user.id), new_user.role.value)


@app.post(
    "/api/v1/auth/login",
    response_model=TokenResponse,
    tags=["Auth"],
)
def login_user(
    data: LoginRequest,
    db: Session = Depends(get_db),
):
    user = db.query(UserDB).filter(UserDB.email == data.email).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if user.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is blocked",
        )

    now = datetime.now(timezone.utc)
    user.last_login_at = now
    user.updated_at = now
    db.commit()

    return create_token_pair(str(user.id), user.role.value)


@app.post(
    "/api/v1/auth/refresh",
    response_model=AccessTokenResponse,
    tags=["Auth"],
)
def refresh_access_token(
    data: RefreshRequest,
    db: Session = Depends(get_db),
):
    payload = decode_token(data.refresh_token, expected_type="refresh")
    try:
        user_id = uuid.UUID(payload["sub"])
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
        )

    user = db.query(UserDB).filter(UserDB.id == user_id).first()
    if not user or user.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User is inactive or blocked",
        )

    new_access_token = create_token(
        subject=str(user.id),
        role=user.role.value,
        token_type="access",
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    )

    return AccessTokenResponse(access_token=new_access_token)


@app.get(
    "/api/v1/auth/me",
    response_model=CurrentUserResponse,
    tags=["Auth"],
)
def get_me(current_user: UserDB = Depends(get_current_user)):
    return current_user


# ==========================================
# 7. ПОЛУЧЕНИЕ СПИСКА УЧЕНИКОВ
# ==========================================

@app.get(
    "/api/v1/students/",
    response_model=list[StudentResponse],
    tags=["Students"],
)
def get_students(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(require_roles(UserRole.tutor, UserRole.admin)),
):
    students = (
        db.query(StudentDB, UserDB)
        .join(UserDB, StudentDB.user_id == UserDB.id)
        .filter(UserDB.role == UserRole.student)
        .offset(skip)
        .limit(limit)
        .all()
    )

    return [
        {
            "id": student.id,
            "user_id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "phone": student.phone,
            "parent_name": student.parent_name,
            "parent_phone": student.parent_phone,
            "is_blocked": user.is_blocked
        }
        for student, user in students
    ]


# ==========================================
# 8. ДОБАВЛЕНИЕ НОВОГО УЧЕНИКА
# ==========================================

@app.post(
    "/api/v1/students/",
    response_model=StudentResponse,
    status_code=201,
    tags=["Students"],
)
def create_student(
    student: StudentCreate,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(require_roles(UserRole.tutor, UserRole.admin)),
):
    existing_user = (
        db.query(UserDB)
        .filter(UserDB.email == student.email)
        .first()
    )

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    now = datetime.now(timezone.utc)
    new_user = UserDB(
        id=uuid.uuid4(),
        email=student.email,
        password_hash=hash_password(student.password),
        full_name=student.full_name,
        role=UserRole.student,
        is_blocked=False,
        created_at=now,
        updated_at=now
    )

    try:
        db.add(new_user)
        db.flush()

        new_student = StudentDB(
            id=uuid.uuid4(),
            user_id=new_user.id,
            phone=student.phone,
            parent_name=student.parent_name,
            parent_phone=student.parent_phone,
            created_at=now
        )

        db.add(new_student)
        db.commit()
        db.refresh(new_student)

    except Exception:
        db.rollback()
        raise

    return {
        "id": new_student.id,
        "user_id": new_user.id,
        "email": new_user.email,
        "full_name": new_user.full_name,
        "phone": new_student.phone,
        "parent_name": new_student.parent_name,
        "parent_phone": new_student.parent_phone,
        "is_blocked": new_user.is_blocked
    }


# ==========================================
# 9. СОЗДАНИЕ ВРЕМЕННОГО СЛОТА
# ==========================================

@app.post(
    "/api/v1/temporary-slots/",
    response_model=TemporarySlotResponse,
    status_code=201,
    tags=["Temporary Slots"],
)
def create_temporary_slot(
    slot: TemporarySlotCreate,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(require_roles(UserRole.tutor, UserRole.admin)),
):
    # Проверка временного интервала
    if slot.start_at >= slot.end_at:
        raise HTTPException(
            status_code=400,
            detail="End time must be later than start time"
        )

    # Проверка существования преподавателя
    tutor = (
        db.query(TutorDB)
        .filter(TutorDB.id == slot.tutor_id)
        .first()
    )

    if not tutor:
        raise HTTPException(
            status_code=404,
            detail="Tutor not found"
        )

    # Проверка пересечений
    overlapping_slot = (
        db.query(TemporarySlotDB)
        .filter(
            TemporarySlotDB.tutor_id == slot.tutor_id,
            TemporarySlotDB.start_at < slot.end_at,
            TemporarySlotDB.end_at > slot.start_at
        )
        .first()
    )

    if overlapping_slot:
        raise HTTPException(
            status_code=409,
            detail="Time slot overlaps with an existing slot"
        )

    new_slot = TemporarySlotDB(
        tutor_id=slot.tutor_id,
        start_at=slot.start_at,
        end_at=slot.end_at,
        created_at=datetime.now(timezone.utc),
    )

    db.add(new_slot)
    db.commit()
    db.refresh(new_slot)

    return new_slot


# ==========================================
# 10. ПОЛУЧЕНИЕ СПИСКА СЛОТОВ
# ==========================================

@app.get(
    "/api/v1/temporary-slots/",
    response_model=list[TemporarySlotResponse],
    tags=["Temporary Slots"],
)
def get_temporary_slots(
    tutor_id: Optional[uuid.UUID] = None,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(get_current_user),
):
    query = db.query(TemporarySlotDB)

    if tutor_id:
        query = query.filter(
            TemporarySlotDB.tutor_id == tutor_id
        )

    return query.order_by(TemporarySlotDB.start_at).all()