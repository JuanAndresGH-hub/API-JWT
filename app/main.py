from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
from . import models, crud, schemas, auth
from .database import SessionLocal

app = FastAPI()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.post("/users/register", response_model=schemas.UserResponse)
def register_user(user: schemas.UserCreate, db: Session = Depends(get_db)):
    try:
        db_user = crud.get_user_by_email(db, email=user.email)
        if db_user:
            raise HTTPException(status_code=400, detail="Email already registered")

        # Asignar el rol correctamente
        user_role = user.role if user.role in ["admin", "user"] else "user"

        return crud.create_user(db=db, user=user, role=user_role)

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")  # Capturamos el error


@app.post("/users/login", response_model=schemas.Token)
def login_user(user: schemas.UserLogin, db: Session = Depends(get_db)):
    db_user = crud.get_user_by_email(db, email=user.email)
    if not db_user or not auth.verify_password(user.password, db_user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Incluir el rol en el token
    access_token = auth.create_access_token(data={"sub": db_user.email, "role": db_user.role})
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/users/me", response_model=schemas.UserResponse)
def get_user_me(db: Session = Depends(get_db), payload: dict = Depends(auth.verify_token)):
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    email = payload.get("sub")
    db_user = crud.get_user_by_email(db, email=email)
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    return db_user


@app.get("/admin-only")
def admin_only(role: str = Depends(auth.get_current_user_role)):
    if role != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return {"message": "Welcome, Admin!"}