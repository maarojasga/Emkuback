"""
Script para inicializar la base de datos y crear un usuario admin de ejemplo
"""
from database import engine, SessionLocal
from models import Base, User
from auth_utils import get_password_hash
import os

def init_db():
    """Crear todas las tablas"""
    print("Creando tablas en la base de datos...")
    Base.metadata.create_all(bind=engine)
    print("Tablas creadas exitosamente")

def create_admin_user():
    """Crear usuario admin de prueba"""
    db = SessionLocal()
    try:
        # Verificar si ya existe un usuario admin
        existing_admin = db.query(User).filter(User.email == "admin@emkubar.com").first()
        if existing_admin:
            print("⚠️  Usuario admin ya existe")
            return
        
        # Crear usuario admin
        admin = User(
            email="admin@emkubar.com",
            hashed_password=get_password_hash("admin123"),
            full_name="Administrador Emkubar",
            is_active=True
        )
        db.add(admin)
        db.commit()
        print("Usuario admin creado exitosamente")
        print("   Email: admin@emkubar.com")
        print("   Password: admin123")
        print("   ⚠️  Cambiar password en producción!")
    except Exception as e:
        print(f"❌ Error al crear usuario admin: {e}")
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    print("\n🚀 Inicializando base de datos de Emkubar Auth Service\n")
    
    # Crear tablas
    init_db()
    
    # Crear usuario admin si estamos en desarrollo
    if os.getenv("ENVIRONMENT", "development") == "development":
        print("\n👤 Creando usuario admin de prueba...")
        create_admin_user()
    
    print("\n✨ Inicialización completada\n")