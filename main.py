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
from email_verification import EmailVerificationService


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
    is_email_verified = Column(Boolean, default=False)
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
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False
    )
    bio = Column(String)
    timezone = Column(String)
    created_at = Column(DateTime(timezone=True))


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
    email: EmailStr = Field(..., examples=["student@example.com"])
    password: str = Field(..., min_length=8, examples=["StrongPass123"])
    full_name: str = Field(..., examples=["Иван Иванов"])
    role: RegisterRole = Field(default=RegisterRole.student, description="Роль при регистрации: student или tutor")
    phone: Optional[str] = Field(default=None, examples=["+79991234567"])
    parent_name: Optional[str] = Field(default=None, examples=["Мария Иванова"])
    parent_phone: Optional[str] = Field(default=None, examples=["+79997654321"])


class LoginRequest(BaseModel):
    email: EmailStr = Field(..., examples=["student@example.com"])
    password: str = Field(..., examples=["StrongPass123"])


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., description="Действующий JWT refresh-токен")


class VerifyEmailRequest(BaseModel):
    email: EmailStr = Field(..., examples=["student@example.com"])
    code: str = Field(..., min_length=6, max_length=6, examples=["123456"])


class ResendVerificationRequest(BaseModel):
    email: EmailStr = Field(..., examples=["student@example.com"])


class MessageResponse(BaseModel):
    message: str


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
    is_email_verified: bool
    last_login_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class StudentProfileData(BaseModel):
    id: uuid.UUID
    phone: Optional[str] = None
    parent_name: Optional[str] = None
    parent_phone: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class TutorProfileData(BaseModel):
    id: uuid.UUID
    bio: Optional[str] = None
    timezone: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class UserProfileResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_blocked: bool
    is_email_verified: bool
    last_login_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    student_profile: Optional[StudentProfileData] = None
    tutor_profile: Optional[TutorProfileData] = None

    model_config = ConfigDict(from_attributes=True)


class UserProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=1, examples=["Иван Петров"])
    email: Optional[EmailStr] = Field(default=None, examples=["new_email@example.com"])
    # Поля ученика
    phone: Optional[str] = Field(default=None, examples=["+79990001122"])
    parent_name: Optional[str] = Field(default=None, examples=["Елена Петрова"])
    parent_phone: Optional[str] = Field(default=None, examples=["+79993334455"])
    # Поля репетитора
    bio: Optional[str] = Field(default=None, examples=["Преподаватель математики, стаж 5 лет"])
    timezone: Optional[str] = Field(default=None, examples=["Asia/Krasnoyarsk"])


class StudentCreate(BaseModel):
    email: EmailStr = Field(..., examples=["new_student@example.com"])
    password: str = Field(..., min_length=8, examples=["SecretPass123"])
    full_name: str = Field(..., examples=["Анна Смирнова"])
    phone: Optional[str] = Field(default=None, examples=["+79991112233"])
    parent_name: Optional[str] = Field(default=None, examples=["Ольга Смирнова"])
    parent_phone: Optional[str] = Field(default=None, examples=["+79994445566"])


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
    start_at: datetime = Field(..., examples=["2026-12-10T10:00:00Z"])
    end_at: datetime = Field(..., examples=["2026-12-10T11:00:00Z"])


class TemporarySlotResponse(BaseModel):
    id: uuid.UUID
    tutor_id: uuid.UUID
    start_at: datetime
    end_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ==========================================
# 5. FASTAPI И ЗАВИСИМОСТИ (БД + JWT)
# ==========================================

tags_metadata = [
    {
        "name": "Auth",
        "description": "Регистрация, подтверждение email, вход в систему, обновление JWT-токенов и проверка текущей сессии.",
    },
    {
        "name": "Profile",
        "description": "Получение и обновление профиля текущего авторизованного пользователя.",
    },
    {
        "name": "Students",
        "description": "Управление списком учеников (доступно репетиторам и администраторам).",
    },
    {
        "name": "Temporary Slots",
        "description": "Создание и просмотр временных слотов расписания репетиторов.",
    },
]

app = FastAPI(
    title="TutorSpace API",
    description=(
        "REST API для платформы репетиторства **TutorSpace**.\n\n"
        "### Авторизация\n"
        "Для доступа к защищённым эндпоинтам получите `access_token` через `/api/v1/auth/login` "
        "или `/api/v1/auth/register`, затем нажмите кнопку **Authorize** справа вверху и вставьте токен."
    ),
    version="1.0.0",
    openapi_tags=tags_metadata,
)

bearer_scheme = HTTPBearer(auto_error=False)
email_verification_service = EmailVerificationService(code_ttl_minutes=15)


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


def _build_profile_response(user: UserDB, db: Session) -> UserProfileResponse:
    student_profile = None
    tutor_profile = None

    if user.role == UserRole.student:
        student = db.query(StudentDB).filter(StudentDB.user_id == user.id).first()
        if student:
            student_profile = StudentProfileData.model_validate(student)
    elif user.role == UserRole.tutor:
        tutor = db.query(TutorDB).filter(TutorDB.user_id == user.id).first()
        if tutor:
            tutor_profile = TutorProfileData.model_validate(tutor)

    return UserProfileResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_blocked=user.is_blocked,
        is_email_verified=bool(user.is_email_verified),
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        updated_at=user.updated_at,
        student_profile=student_profile,
        tutor_profile=tutor_profile,
    )


# ==========================================
# 6. АВТОРИЗАЦИЯ И РЕГИСТРАЦИЯ
# ==========================================

@app.post(
    "/api/v1/auth/register",
    response_model=TokenResponse,
    status_code=201,
    tags=["Auth"],
    summary="Регистрация пользователя",
    description="Создаёт нового пользователя (ученика или репетитора), отправляет код подтверждения на email и возвращает пару JWT-токенов.",
    responses={409: {"description": "Email уже зарегистрирован"}},
)
def register_user(
    data: RegisterRequest,
    db: Session = Depends(get_db),
):
    existing_user = db.query(UserDB).filter(UserDB.email == data.email).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="Email already registered")

    now = datetime.now(timezone.utc)
    user_role = UserRole(data.role.value)

    new_user = UserDB(
        id=uuid.uuid4(),
        email=data.email,
        password_hash=hash_password(data.password),
        full_name=data.full_name,
        role=user_role,
        is_blocked=False,
        is_email_verified=False,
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
                    created_at=now,
                )
            )

        db.commit()
        db.refresh(new_user)
    except Exception:
        db.rollback()
        raise

    email_verification_service.send_verification_code(new_user.email)

    return create_token_pair(str(new_user.id), new_user.role.value)


@app.post(
    "/api/v1/auth/verify-email",
    response_model=MessageResponse,
    tags=["Auth"],
    summary="Подтверждение email по коду",
    description="Проверяет 6-значный код из письма и активирует учётную запись пользователя.",
    responses={
        400: {"description": "Неверный или просроченный код"},
        404: {"description": "Пользователь не найден"},
    },
)
def verify_email(
    data: VerifyEmailRequest,
    db: Session = Depends(get_db),
):
    user = db.query(UserDB).filter(UserDB.email == data.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.is_email_verified:
        return MessageResponse(message="Email is already verified")

    if not email_verification_service.verify_code(user.email, data.code):
        raise HTTPException(status_code=400, detail="Invalid or expired verification code")

    user.is_email_verified = True
    user.updated_at = datetime.now(timezone.utc)
    db.commit()

    return MessageResponse(message="Email successfully verified")


@app.post(
    "/api/v1/auth/resend-verification",
    response_model=MessageResponse,
    tags=["Auth"],
    summary="Повторная отправка кода подтверждения",
    responses={404: {"description": "Пользователь не найден"}},
)
def resend_verification(
    data: ResendVerificationRequest,
    db: Session = Depends(get_db),
):
    user = db.query(UserDB).filter(UserDB.email == data.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.is_email_verified:
        return MessageResponse(message="Email is already verified")

    email_verification_service.send_verification_code(user.email)
    return MessageResponse(message="Verification code sent")


@app.post(
    "/api/v1/auth/login",
    response_model=TokenResponse,
    tags=["Auth"],
    summary="Вход в систему",
    description="Проверяет email, пароль и статус подтверждения почты. Возвращает `access_token` и `refresh_token`.",
    responses={
        401: {"description": "Неверный email или пароль"},
        403: {"description": "Пользователь заблокирован или email не подтверждён"},
    },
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

    if not user.is_email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email is not verified",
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
    summary="Обновление access-токена",
    description="Выдаёт новый `access_token` по действующему `refresh_token`.",
    responses={401: {"description": "Невалидный или просроченный refresh-токен"}},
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
    summary="Краткая информация о текущем пользователе",
    responses={401: {"description": "Требуется авторизация"}},
)
def get_me(current_user: UserDB = Depends(get_current_user)):
    return current_user


# ==========================================
# 7. ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ (GET / PATCH)
# ==========================================

@app.get(
    "/api/v1/profile",
    response_model=UserProfileResponse,
    tags=["Profile"],
    summary="Получить профиль текущего пользователя",
    description="Возвращает полные данные учётной записи и связанный ролевой профиль (`student_profile` или `tutor_profile`).",
    responses={401: {"description": "Требуется авторизация"}},
)
def get_user_profile(
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(get_current_user),
):
    return _build_profile_response(current_user, db)


@app.patch(
    "/api/v1/profile",
    response_model=UserProfileResponse,
    tags=["Profile"],
    summary="Обновить профиль текущего пользователя",
    description=(
        "Частично обновляет профиль авторизованного пользователя. "
        "Поля `phone`, `parent_name`, `parent_phone` применяются для роли `student`, "
        "поля `bio`, `timezone` — для роли `tutor`."
    ),
    responses={
        401: {"description": "Требуется авторизация"},
        409: {"description": "Указанный email уже занят"},
    },
)
def update_user_profile(
    data: UserProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(get_current_user),
):
    update_fields = data.model_dump(exclude_unset=True)

    if "email" in update_fields and update_fields["email"] != current_user.email:
        existing_user = (
            db.query(UserDB)
            .filter(UserDB.email == update_fields["email"])
            .first()
        )
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already registered",
            )
        current_user.email = update_fields["email"]

    if "full_name" in update_fields and update_fields["full_name"] is not None:
        current_user.full_name = update_fields["full_name"]

    if current_user.role == UserRole.student:
        student = db.query(StudentDB).filter(StudentDB.user_id == current_user.id).first()
        if student:
            for field in ("phone", "parent_name", "parent_phone"):
                if field in update_fields:
                    setattr(student, field, update_fields[field])

    elif current_user.role == UserRole.tutor:
        tutor = db.query(TutorDB).filter(TutorDB.user_id == current_user.id).first()
        if tutor:
            for field in ("bio", "timezone"):
                if field in update_fields:
                    setattr(tutor, field, update_fields[field])

    current_user.updated_at = datetime.now(timezone.utc)

    try:
        db.commit()
        db.refresh(current_user)
    except Exception:
        db.rollback()
        raise

    return _build_profile_response(current_user, db)


# ==========================================
# 8. УПРАВЛЕНИЕ УЧЕНИКАМИ
# ==========================================

@app.get(
    "/api/v1/students/",
    response_model=list[StudentResponse],
    tags=["Students"],
    summary="Получить список учеников",
    description="Возвращает список учеников с пагинацией (`skip`, `limit`). Доступно для ролей `tutor` и `admin`.",
    responses={
        401: {"description": "Требуется авторизация"},
        403: {"description": "Недостаточно прав"},
    },
)
def get_students(
    skip: int = Query(0, ge=0, description="Сколько записей пропустить"),
    limit: int = Query(100, ge=1, le=500, description="Максимальное количество записей"),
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
            "is_blocked": user.is_blocked,
        }
        for student, user in students
    ]


@app.post(
    "/api/v1/students/",
    response_model=StudentResponse,
    status_code=201,
    tags=["Students"],
    summary="Добавить нового ученика",
    description="Создаёт учётную запись ученика и его профиль. Доступно для ролей `tutor` и `admin`.",
    responses={
        401: {"description": "Требуется авторизация"},
        403: {"description": "Недостаточно прав"},
        409: {"description": "Email уже зарегистрирован"},
    },
)
def create_student(
    student: StudentCreate,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(require_roles(UserRole.tutor, UserRole.admin)),
):
    existing_user = db.query(UserDB).filter(UserDB.email == student.email).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="Email already registered")

    now = datetime.now(timezone.utc)
    new_user = UserDB(
        id=uuid.uuid4(),
        email=student.email,
        password_hash=hash_password(student.password),
        full_name=student.full_name,
        role=UserRole.student,
        is_blocked=False,
        is_email_verified=False,
        created_at=now,
        updated_at=now,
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
            created_at=now,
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
        "is_blocked": new_user.is_blocked,
    }


# ==========================================
# 9. ВРЕМЕННЫЕ СЛОТЫ
# ==========================================

@app.post(
    "/api/v1/temporary-slots/",
    response_model=TemporarySlotResponse,
    status_code=201,
    tags=["Temporary Slots"],
    summary="Создать временной слот",
    description="Добавляет свободный временной слот для репетитора с проверкой пересечений.",
    responses={
        400: {"description": "Время окончания должно быть позже времени начала"},
        404: {"description": "Репетитор не найден"},
        409: {"description": "Слот пересекается с существующим"},
    },
)
def create_temporary_slot(
    slot: TemporarySlotCreate,
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(require_roles(UserRole.tutor, UserRole.admin)),
):
    if slot.start_at >= slot.end_at:
        raise HTTPException(
            status_code=400,
            detail="End time must be later than start time",
        )

    tutor = db.query(TutorDB).filter(TutorDB.id == slot.tutor_id).first()
    if not tutor:
        raise HTTPException(status_code=404, detail="Tutor not found")

    overlapping_slot = (
        db.query(TemporarySlotDB)
        .filter(
            TemporarySlotDB.tutor_id == slot.tutor_id,
            TemporarySlotDB.start_at < slot.end_at,
            TemporarySlotDB.end_at > slot.start_at,
        )
        .first()
    )

    if overlapping_slot:
        raise HTTPException(
            status_code=409,
            detail="Time slot overlaps with an existing slot",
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


@app.get(
    "/api/v1/temporary-slots/",
    response_model=list[TemporarySlotResponse],
    tags=["Temporary Slots"],
    summary="Получить список временных слотов",
    description="Возвращает список временных слотов, отсортированных по дате начала. Можно отфильтровать по `tutor_id`.",
    responses={401: {"description": "Требуется авторизация"}},
)
def get_temporary_slots(
    tutor_id: Optional[uuid.UUID] = Query(default=None, description="Фильтр по UUID репетитора"),
    db: Session = Depends(get_db),
    current_user: UserDB = Depends(get_current_user),
):
    query = db.query(TemporarySlotDB)
    if tutor_id:
        query = query.filter(TemporarySlotDB.tutor_id == tutor_id)
    return query.order_by(TemporarySlotDB.start_at).all()