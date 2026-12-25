from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from certguard.controller.auth import SESSION_COOKIE_NAME, OperatorAuthService

router = APIRouter(prefix="/api/auth")


class SessionLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1)


class AuthStatusResponse(BaseModel):
    auth_required: bool
    authenticated: bool


def _set_session_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


@router.get("/status", response_model=AuthStatusResponse)
async def get_auth_status(request: Request) -> AuthStatusResponse:
    auth: OperatorAuthService = request.app.state.auth_service
    return AuthStatusResponse(
        auth_required=auth.enabled,
        authenticated=auth.is_authenticated(request.cookies.get(SESSION_COOKIE_NAME)),
    )


@router.post("/session", response_model=AuthStatusResponse)
async def create_session(
    payload: SessionLoginRequest,
    response: Response,
    request: Request,
) -> AuthStatusResponse:
    auth: OperatorAuthService = request.app.state.auth_service
    if not auth.enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="operator authentication is disabled",
        )
    if not auth.verify_admin_token(payload.token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid admin token",
        )
    token = auth.create_session()
    _set_session_cookie(response, token, auth.session_ttl_seconds)
    return AuthStatusResponse(auth_required=True, authenticated=True)


@router.delete("/session", response_model=AuthStatusResponse)
async def delete_session(
    response: Response,
    request: Request,
) -> AuthStatusResponse:
    auth: OperatorAuthService = request.app.state.auth_service
    auth.revoke_session(request.cookies.get(SESSION_COOKIE_NAME))
    _clear_session_cookie(response)
    return AuthStatusResponse(auth_required=auth.enabled, authenticated=False)
