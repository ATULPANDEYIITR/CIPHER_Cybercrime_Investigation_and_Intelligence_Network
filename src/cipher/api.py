"""FastAPI application for CIPHER case and evidence-custody workflows."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import Settings
from .database import Database
from .errors import Conflict, IntegrityFailure, NotFound
from .identity import (
    DUMMY_PASSWORD_HASH,
    IdentityStore,
    Principal,
    login_attempt_key,
    verify_password,
)
from .queries import initialize_search_indexes, search_cases, search_evidence
from .schemas import (
    AuditEventResponse,
    CaseCreate,
    CaseResponse,
    CaseUpdate,
    CustodyChainResponse,
    CustodyEventResponse,
    CustodyTransferCreate,
    EvidenceCreate,
    EvidenceResponse,
    LoginRequest,
    LoginResponse,
    UserCreate,
    UserResponse,
    UserUpdate,
)
from .security import require_api_key

logger = logging.getLogger("cipher")
READ_ROLES = ("ADMIN", "INVESTIGATOR", "REVIEWER", "AUDITOR")
WRITE_ROLES = ("ADMIN", "INVESTIGATOR")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    app.state.database.initialize()
    initialize_search_indexes(app.state.database)
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build an app instance; tests can pass isolated settings and database paths."""
    runtime = settings or Settings.from_env()
    database = Database(
        runtime.database_path,
        runtime.audit_hmac_key,
        database_url=runtime.database_url,
    )
    identity = IdentityStore(database, runtime.audit_hmac_key)
    legacy_auth = require_api_key(runtime.api_token, runtime.audit_hmac_key)
    app = FastAPI(
        title="CIPHER Cybercrime Investigation and Intelligence Network",
        description=(
            "Case registry, investigator access control, application audit, and "
            "digital-evidence custody metadata API. Evidence files are not stored."
        ),
        version="0.6.0",
        docs_url="/docs" if runtime.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if runtime.enable_docs else None,
        lifespan=_lifespan,
    )
    app.state.database = database
    app.state.identity = identity

    def current_principal(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Principal:
        if not runtime.is_security_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Service security is not configured",
            )
        if runtime.auth_mode == "token":
            legacy_auth(authorization)
            return Principal(
                user_id=None,
                email="service-token",
                display_name="Service API token",
                role="ADMIN",
            )
        if not authorization:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer session required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        scheme, separator, supplied = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or not supplied.strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid bearer session",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = identity.principal_for_token(supplied.strip())
        if principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session is invalid, expired, or revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    def require_roles(*roles: str):
        def dependency(principal: Principal = Depends(current_principal)) -> Principal:
            if principal.role not in roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Your account does not have permission to perform this action",
                )
            return principal

        return dependency

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'; "
            "frame-ancestors 'none'; object-src 'none'"
        )
        return response

    @app.exception_handler(NotFound)
    async def not_found_handler(_request: Request, exc: NotFound):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(Conflict)
    async def conflict_handler(_request: Request, exc: Conflict):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(IntegrityFailure)
    async def integrity_handler(_request: Request, exc: IntegrityFailure):
        logger.error("An integrity verification failed")
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, exc: RequestValidationError):
        safe_errors = [
            {
                "loc": error.get("loc", []),
                "msg": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": safe_errors})

    @app.get("/", include_in_schema=False)
    def application_console():
        return FileResponse(Path(__file__).parent / "static" / "index.html")

    app.mount(
        "/assets",
        StaticFiles(directory=Path(__file__).parent / "static"),
        name="assets",
    )

    @app.get("/healthz", tags=["health"])
    def healthz():
        if not runtime.is_security_configured:
            raise HTTPException(status_code=503, detail="Service security is not configured")
        try:
            database.ping()
        except Exception:
            logger.exception("Database health check failed")
            raise HTTPException(status_code=503, detail="Database is unavailable") from None
        return {"status": "ok"}

    @app.post("/api/v1/auth/login", response_model=LoginResponse, tags=["authentication"])
    def login(payload: LoginRequest, request: Request):
        if runtime.auth_mode != "identity":
            raise HTTPException(status_code=404, detail="Identity login is not enabled")
        if not runtime.is_security_configured:
            raise HTTPException(status_code=503, detail="Service security is not configured")
        remote_host = request.client.host if request.client else "unknown"
        attempt_key = login_attempt_key(payload.email, remote_host, runtime.audit_hmac_key)
        if identity.is_login_limited(attempt_key):
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again after the login window expires.",
                headers={"Retry-After": "900"},
            )
        user = identity.get_user_by_email(payload.email)
        stored_hash = user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH
        password_valid = verify_password(payload.password, stored_hash)
        if user is None or not user["is_active"] or not password_valid:
            identity.record_login_failure(attempt_key)
            raise HTTPException(
                status_code=401,
                detail="Email or password is incorrect",
                headers={"WWW-Authenticate": "Bearer"},
            )
        identity.clear_login_failures(attempt_key)
        access_token, expires_at, _session_id = identity.create_session(
            user["id"], runtime.session_ttl_minutes
        )
        public_user = identity.get_user(user["id"])
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_at": expires_at,
            "user": public_user,
        }

    router = APIRouter(prefix="/api/v1")

    @router.get("/auth/me", tags=["authentication"])
    def who_am_i(principal: Principal = Depends(current_principal)):
        return principal.public_dict()

    @router.post(
        "/auth/logout",
        tags=["authentication"],
        dependencies=[Depends(require_roles(*READ_ROLES))],
    )
    def logout(principal: Principal = Depends(current_principal)):
        if runtime.auth_mode != "identity":
            raise HTTPException(status_code=404, detail="Identity logout is not enabled")
        identity.revoke_session(principal)
        return {"status": "signed_out"}

    @router.get(
        "/users",
        response_model=list[UserResponse],
        tags=["user administration"],
        dependencies=[Depends(require_roles("ADMIN"))],
    )
    def list_users(
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        return identity.list_users(limit, offset)

    @router.post(
        "/users",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["user administration"],
        dependencies=[Depends(require_roles("ADMIN"))],
    )
    def create_user(
        payload: UserCreate,
        principal: Principal = Depends(current_principal),
    ):
        return identity.create_user(
            email=payload.email,
            display_name=payload.display_name,
            password=payload.password,
            role=payload.role,
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.patch(
        "/users/{user_id}",
        response_model=UserResponse,
        tags=["user administration"],
        dependencies=[Depends(require_roles("ADMIN"))],
    )
    def update_user(
        user_id: str,
        payload: UserUpdate,
        principal: Principal = Depends(current_principal),
    ):
        changes = payload.model_dump(exclude_unset=True, exclude_none=True)
        return identity.update_user(
            user_id,
            changes,
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.get(
        "/audit-events",
        response_model=list[AuditEventResponse],
        tags=["audit"],
        dependencies=[Depends(require_roles("ADMIN", "AUDITOR"))],
    )
    def list_audit_events(
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        return identity.list_audit_events(limit, offset)

    @router.post(
        "/cases",
        response_model=CaseResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_roles(*WRITE_ROLES))],
    )
    def create_case(
        payload: CaseCreate,
        principal: Principal = Depends(current_principal),
    ):
        return database.create_case(
            payload.model_dump(),
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.get(
        "/cases",
        response_model=list[CaseResponse],
        dependencies=[Depends(require_roles(*READ_ROLES))],
    )
    def list_cases(
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        case_status: Annotated[
            Literal["OPEN", "UNDER_REVIEW", "CLOSED"] | None, Query(alias="status")
        ] = None,
        priority: Literal["LOW", "NORMAL", "HIGH", "CRITICAL"] | None = None,
        q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    ):
        return search_cases(
            database,
            limit,
            offset,
            status=case_status,
            priority=priority,
            q=q,
        )

    @router.get(
        "/cases/{case_id}",
        response_model=CaseResponse,
        dependencies=[Depends(require_roles(*READ_ROLES))],
    )
    def get_case(case_id: str):
        return database.get_case(case_id)

    @router.patch(
        "/cases/{case_id}",
        response_model=CaseResponse,
        dependencies=[Depends(require_roles(*WRITE_ROLES))],
    )
    def update_case(
        case_id: str,
        payload: CaseUpdate,
        principal: Principal = Depends(current_principal),
    ):
        changes = payload.model_dump(exclude_unset=True, exclude_none=True)
        return database.update_case(
            case_id,
            changes,
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.post(
        "/cases/{case_id}/evidence",
        response_model=EvidenceResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_roles(*WRITE_ROLES))],
    )
    def register_evidence(
        case_id: str,
        payload: EvidenceCreate,
        principal: Principal = Depends(current_principal),
    ):
        data = payload.model_dump()
        if runtime.auth_mode == "identity":
            data["submitted_by"] = principal.display_name
        return database.create_evidence(
            case_id,
            data,
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.get(
        "/cases/{case_id}/evidence",
        response_model=list[EvidenceResponse],
        dependencies=[Depends(require_roles(*READ_ROLES))],
    )
    def list_evidence(
        case_id: str,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
        reference: Annotated[str | None, Query(min_length=3, max_length=64)] = None,
        sha256_digest: Annotated[str | None, Query(pattern=r"^[A-Fa-f0-9]{64}$")] = None,
    ):
        return search_evidence(
            database,
            case_id,
            limit,
            offset,
            q=q,
            reference=reference,
            sha256_digest=sha256_digest,
        )

    @router.post(
        "/evidence/{evidence_id}/custody-transfers",
        response_model=CustodyEventResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_roles(*WRITE_ROLES))],
    )
    def transfer_custody(
        evidence_id: str,
        payload: CustodyTransferCreate,
        principal: Principal = Depends(current_principal),
    ):
        data = payload.model_dump()
        if runtime.auth_mode == "identity":
            data["actor"] = principal.display_name
        return database.add_custody_transfer(
            evidence_id,
            data,
            actor_user_id=principal.user_id,
            actor_label=principal.display_name,
        )

    @router.get(
        "/evidence/{evidence_id}/custody-chain",
        response_model=CustodyChainResponse,
        dependencies=[Depends(require_roles(*READ_ROLES))],
    )
    def get_custody_chain(evidence_id: str):
        return database.get_custody_chain(evidence_id)

    app.include_router(router)
    return app


app = create_app()
