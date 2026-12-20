
from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class GoogleLoginStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_id: Annotated[
        str,
        Field(min_length=1, max_length=255),
    ]

    redirect_uri: Annotated[
        str,
        Field(min_length=1, max_length=2048),
    ]

    code_challenge: Annotated[
        str,
        Field(
            min_length=43,
            max_length=43,
            pattern=r"^[A-Za-z0-9_-]+$",
        ),
    ]


class GoogleLoginStartResponse(BaseModel):
    attempt_id: str
    state: str
    nonce: str
    expires_at: datetime


class GoogleLoginCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_code: Annotated[
        str,
        Field(min_length=1, max_length=4096),
    ]

    state: Annotated[
        str,
        Field(min_length=1, max_length=256),
    ]

    client_id: Annotated[
        str,
        Field(min_length=1, max_length=255),
    ]

    redirect_uri: Annotated[
        str,
        Field(min_length=1, max_length=2048),
    ]

    code_verifier: Annotated[
        str,
        Field(
            min_length=43,
            max_length=128,
            pattern=r"^[A-Za-z0-9._~-]+$",
        ),
    ]

    device_name: Annotated[
        str | None,
        Field(max_length=255),
    ] = None


class GoogleNativeLoginStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GoogleNativeLoginStartResponse(BaseModel):
    attempt_id: UUID
    state: str
    nonce: str
    expires_at: datetime


class GoogleNativeLoginCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id_token: Annotated[
        str,
        Field(min_length=1, max_length=8192),
    ]

    state: Annotated[
        str,
        Field(
            min_length=43,
            max_length=128,
            pattern=r"^[A-Za-z0-9_-]+$",
        ),
    ]

    device_name: Annotated[
        str | None,
        Field(max_length=255),
    ] = None
