from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import jwt
import os

from database import get_db
from models import User
from schemas import TokenData

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "123456")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

security = HTTPBearer()

def decode_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Decodifica y valida el JWT token"""
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id: int = payload.get("user_id")
        org_id: int = payload.get("org_id")
        role: str = payload.get("role")
        is_platform_admin: bool = payload.get("is_platform_admin", False)
        
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token inválido"
            )
            
        return TokenData(
            user_id=user_id,
            org_id=org_id,
            role=role,
            is_platform_admin=is_platform_admin
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expirado"
        )
    except jwt.JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido"
        )

def get_current_user(token_data: TokenData = Depends(decode_token), db: Session = Depends(get_db)):
    """Obtiene el usuario actual a partir del token"""
    user = db.query(User).filter(User.id == token_data.user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario no encontrado"
        )
    return user

def get_admin_user(current_user: User = Depends(get_current_user)):
    """Verifica que el usuario sea administrador (SuperAdmin o OrgAdmin)"""
    if not (current_user.is_platform_admin or current_user.role in ["SuperAdmin", "OrgAdmin"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permisos insuficientes"
        )
    return current_user

def get_super_admin(current_user: User = Depends(get_current_user)):
    """Verifica que el usuario sea SuperAdmin"""
    if not current_user.is_platform_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requiere permisos de SuperAdmin"
        )
    return current_user