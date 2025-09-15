from sqlalchemy.orm import Session
from . import models, schemas
from . import auth
from fastapi import HTTPException

def get_user_by_email(db: Session, email: str):
    return db.query(models.User).filter(models.User.email == email).first()


def create_user(db: Session, user: schemas.UserCreate, role: str):
    db_user = models.User(
        email=user.email,
        name=user.name,
        password=auth.get_password_hash(user.password),
        role=role  # Aquí asignamos el rol correctamente
    )

    try:
        db.add(db_user)
        db.commit()
        db.refresh(db_user)
    except Exception as e:
        db.rollback()  # Deshacer la transacción si algo falla
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")  # Informar el error

    return db_user
