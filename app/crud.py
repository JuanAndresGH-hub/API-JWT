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

def get_users(db: Session):
    return db.query(models.User).all()


def get_user(db: Session, user_id: int):
    return db.query(models.User).filter(models.User.id == user_id).first()


def update_user(db: Session, user_id: int, user_update: schemas.UserUpdate):
    db_user = get_user(db, user_id)
    if not db_user:
        return None

    if user_update.email is not None:
        existing_user = (
            db.query(models.User)
            .filter(models.User.email == user_update.email, models.User.id != user_id)
            .first()
        )
        if existing_user:
            raise HTTPException(status_code=400, detail="Email already registered")
        db_user.email = user_update.email

    if user_update.name is not None:
        db_user.name = user_update.name

    if user_update.password:
        db_user.password = auth.get_password_hash(user_update.password)

    if user_update.role is not None:
        if user_update.role not in ["admin", "user"]:
            raise HTTPException(status_code=400, detail="Invalid role")
        db_user.role = user_update.role

    try:
        db.commit()
        db.refresh(db_user)
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")

    return db_user


def delete_user(db: Session, user_id: int) -> bool:
    db_user = get_user(db, user_id)
    if not db_user:
        return False

    try:
        db.delete(db_user)
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")

    return True
