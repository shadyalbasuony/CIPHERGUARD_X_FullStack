from pydantic import BaseModel, EmailStr, Field

class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

class LoginIn(BaseModel):
    email: EmailStr
    password: str

class UserOut(BaseModel):
    id: int
    email: str
    role: str
    class Config:
        from_attributes = True

class ApprovalIn(BaseModel):
    reason: str = Field(min_length=5, max_length=500)

class RoleUpdateIn(BaseModel):
    role: str

class PromoteUserIn(BaseModel):
    email: EmailStr
