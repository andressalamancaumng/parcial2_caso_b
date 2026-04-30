"""Servicio de auth — CORREGIDO"""

import os
import uuid
from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.context import CryptContext
from dotenv import load_dotenv

# Cargar variables de entorno
load_dotenv()

# JWT secret desde .env
JWT_SECRET = os.getenv("JWT_SECRET")
ALGORITHM = "HS256"

# Contexto bcrypt
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)

# Credenciales desde variables de entorno
DB_CREDS = {
    "user": os.getenv("DB_USER"),
    "password": os.getenv("DB_PASS")
}


def hash_password(password: str) -> str:
    """
    Genera hash seguro usando bcrypt.
    """
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    """
    Verifica contraseña contra hash bcrypt.
    """
    return pwd_context.verify(plain, hashed)


def create_token(data: dict) -> str:
    """
    Genera JWT seguro con:
    - exp
    - iat
    - jti
    """

    payload = data.copy()

    now = datetime.utcnow()

    payload.update({
        "iat": now,
        "exp": now + timedelta(hours=1),
        "jti": str(uuid.uuid4())
    })

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=ALGORITHM
    )


def decode_token(token: str) -> dict:
    """
    Decodifica y valida JWT.
    """

    try:
        token = token.replace("Bearer ", "")

        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[ALGORITHM]
        )

        return payload

    except JWTError:
        raise ValueError("Token inválido o expirado")