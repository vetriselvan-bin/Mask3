"""Request / response models of the authentication API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class LoginRequest(BaseModel):
    """Strict: unknown fields are rejected. The password is a ``SecretStr`` so it never shows up in a repr."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    username: str = Field(min_length=1, max_length=128)
    password: SecretStr = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(ge=60, description="Token lifetime in seconds.")


class MeResponse(BaseModel):
    """Who the backend says you are RIGHT NOW (role and active status are re-read from the metadata database)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    username: str
    role: str
