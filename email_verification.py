import os
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Dict, Tuple


class EmailVerificationService:
    """
    Сервис подтверждения email с помощью одноразового 6-значного кода (OTP).
    """

    def __init__(self, code_ttl_minutes: int = 15):
        self.code_ttl_minutes = code_ttl_minutes
        # Хранилище в памяти: {email: (code, expires_at)}
        self._codes: Dict[str, Tuple[str, datetime]] = {}

        # Настройки SMTP (опционально через переменные окружения)
        self.smtp_host = os.getenv("SMTP_HOST")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER")
        self.smtp_password = os.getenv("SMTP_PASSWORD")
        self.sender_email = os.getenv("SMTP_FROM", self.smtp_user or "noreply@tutorspace.local")

    def generate_code(self, email: str) -> str:
        """Генерирует криптостойкий 6-значный код и сохраняет его с временем жизни."""
        code = f"{secrets.randbelow(1_000_000):06d}"
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=self.code_ttl_minutes)
        self._codes[email.lower()] = (code, expires_at)
        return code

    def send_verification_code(self, email: str) -> str:
        """Генерирует и отправляет проверочный код на указанный email."""
        code = self.generate_code(email)

        if self.smtp_host and self.smtp_user and self.smtp_password:
            msg = EmailMessage()
            msg["Subject"] = "TutorSpace — Подтверждение электронной почты"
            msg["From"] = self.sender_email
            msg["To"] = email
            msg.set_content(
                f"Здравствуйте!\n\n"
                f"Ваш код подтверждения регистрации в TutorSpace: {code}\n"
                f"Код действителен в течение {self.code_ttl_minutes} минут."
            )
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.send_message(msg)
        else:
            # Режим локальной разработки (без настроенного SMTP-сервера)
            print(f"[EMAIL VERIFICATION] To: {email} | Code: {code} (valid {self.code_ttl_minutes} min)")

        return code

    def verify_code(self, email: str, code: str) -> bool:
        """Проверяет валидность и срок действия кода. При успехе удаляет код."""
        key = email.lower()
        record = self._codes.get(key)
        if not record:
            return False

        stored_code, expires_at = record
        if datetime.now(timezone.utc) > expires_at:
            self._codes.pop(key, None)
            return False

        if not secrets.compare_digest(stored_code, code.strip()):
            return False

        self._codes.pop(key, None)
        return True