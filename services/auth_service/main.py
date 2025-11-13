from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import jwt
import bcrypt
from typing import Optional
import os

from database import get_db, engine
from models import Base, User, Organization
from schemas import UserCreate, UserLogin, UserResponse, Token, OrganizationCreate, OrganizationResponse
from dependencies import get_current_user, get_admin_user

Base.metadata.create_all(bind=engine)

app = FastAPI(title="Kinoia Auth Service", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "123456")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

security = HTTPBearer()

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except Exception as e:
        print(f"Error verificando password: {e}")
        return False

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=600)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt

@app.post("/auth/login", response_model=Token)
async def login(user_credentials: UserLogin, db: Session = Depends(get_db)):
    """Endpoint de login que devuelve JWT token y datos del usuario"""
    try:
        print(f"Buscando usuario: {user_credentials.email}")
        user = db.query(User).filter(User.email == user_credentials.email).first()
        
        if not user:
            print("Usuario no encontrado")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Credenciales incorrectas"
            )
        
        print(f"Usuario encontrado: {user.email}")
        print(f"Hash en BD: {user.password}")
        print(f"Password recibida: {user_credentials.password}")
        
        try:
            password_valid = verify_password(user_credentials.password, user.password)
            print(f"Verificación de password: {password_valid}")
        except Exception as e:
            print(f"Error en verify_password: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Error verificando contraseña: {str(e)}"
            )
        
        if not password_valid:
            print("Password incorrecta")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Credenciales incorrectas"
            )
        
        print("Password correcta, generando token...")
        
        access_token_expires = timedelta(minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
        
        token_data = {
            "user_id": user.id,
            "org_id": user.org_id,
            "role": user.role,
            "is_platform_admin": user.is_platform_admin
        }
        
        access_token = create_access_token(
            data=token_data, expires_delta=access_token_expires
        )
        
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user": UserResponse(
                id=user.id,
                name=user.name,
                email=user.email,
                org_id=user.org_id,
                role=user.role,
                is_platform_admin=user.is_platform_admin,
                created_at=user.created_at
            )
        }
        
    except HTTPException:
        raise
    except Exception as e:
        print(f"Error general en login: {e}")
        import traceback
        traceback.print_exc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error interno: {str(e)}"
        )

@app.get("/me", response_model=UserResponse)
async def get_current_user_profile(current_user: User = Depends(get_current_user)):
    """Endpoint que devuelve los datos del usuario autenticado"""
    return UserResponse(
        id=current_user.id,
        name=current_user.name,
        email=current_user.email,
        org_id=current_user.org_id,
        role=current_user.role,
        is_platform_admin=current_user.is_platform_admin,
        created_at=current_user.created_at
    )

@app.post("/users", response_model=UserResponse)
async def create_user(
    user_data: UserCreate, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_admin_user)
):
    """Crear un nuevo usuario (solo admin)"""
    
    existing_user = db.query(User).filter(User.email == user_data.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El email ya está registrado"
        )
    
    if user_data.org_id:
        org = db.query(Organization).filter(Organization.id == user_data.org_id).first()
        if not org:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="La organización especificada no existe"
            )
    
    hashed_password = hash_password(user_data.password)
    
    new_user = User(
        name=user_data.name,
        email=user_data.email,
        password=hashed_password,
        org_id=user_data.org_id,
        role=user_data.role,
        is_platform_admin=user_data.is_platform_admin
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    return UserResponse(
        id=new_user.id,
        name=new_user.name,
        email=new_user.email,
        org_id=new_user.org_id,
        role=new_user.role,
        is_platform_admin=new_user.is_platform_admin,
        created_at=new_user.created_at
    )

@app.post("/organizations", response_model=OrganizationResponse)
async def create_organization(
    org_data: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_admin_user)
):
    """Crear una nueva organización (solo admin)"""
    
    new_org = Organization(name=org_data.name)
    db.add(new_org)
    db.commit()
    db.refresh(new_org)
    
    return OrganizationResponse(
        id=new_org.id,
        name=new_org.name,
        created_at=new_org.created_at
    )

@app.get("/organizations", response_model=list[OrganizationResponse])
async def list_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_admin_user)
):
    """Listar todas las organizaciones (solo admin)"""
    
    organizations = db.query(Organization).all()
    return [
        OrganizationResponse(
            id=org.id,
            name=org.name,
            created_at=org.created_at
        ) for org in organizations
    ]

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "auth_service"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)