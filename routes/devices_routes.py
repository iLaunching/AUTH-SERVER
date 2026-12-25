"""APNs device token registration."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from models.user import User
from routes.auth_routes import get_current_user
from services import push_delivery

router = APIRouter(prefix="/devices", tags=["devices"])


class PushTokenBody(BaseModel):
    token: str
    device_id: str
    environment: str = "production"
    platform: str = "ios"

    @field_validator("token", "device_id")
    @classmethod
    def nonempty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be empty")
        return cleaned

    @field_validator("environment")
    @classmethod
    def environment_ok(cls, value: str) -> str:
        cleaned = (value or "production").strip().lower()
        if cleaned not in {"sandbox", "production"}:
            raise ValueError("environment must be sandbox or production")
        return cleaned


class PushTokenDeleteBody(BaseModel):
    token: str = Field(min_length=1)


@router.post("/push-token", summary="Register the current device APNs token")
async def register_push_token(
    body: PushTokenBody,
    user: User = Depends(get_current_user),
):
    try:
        await push_delivery.upsert_push_token(
            user_id=str(user.id),
            device_id=body.device_id,
            token=body.token,
            platform=body.platform,
            environment=body.environment,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "Could not store push token.", "code": "PUSH_STORE_FAILED"},
        ) from exc
    return {"status": "ok"}


@router.post("/push-token/delete", summary="Remove the current device APNs token")
async def delete_push_token(
    body: PushTokenDeleteBody,
    user: User = Depends(get_current_user),
):
    await push_delivery.delete_push_token(user_id=str(user.id), token=body.token.strip())
    return {"status": "ok"}
