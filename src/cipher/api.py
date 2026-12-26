"""FastAPI application for CIPHER case and evidence custody records."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .config import Settings
from .database import Database
from .errors import Conflict, IntegrityFailure, NotFound
from .queries import initialize_search_indexes, search_cases, search_evidence
from .schemas import (
    CaseCreate,
    CaseResponse,
    CaseUpdate,
    CustodyChainResponse,
    CustodyEventResponse,
    CustodyTransferCreate,
    EvidenceCreate,
    EvidenceResponse,
)
from .security import require_api_key

logger = logging.getLogger("cipher")


@asynccontextmanager
async def _lifespan(app: FastAPI):
    app.state.database.initialize()
    initialize_search_indexes(app.state.database)
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build an app instance; tests can pass isolated settings and database paths."""
    runtime = settings or Settings.from_env()
    database = Database(runtime.database_path, runtime.audit_hmac_key)
    app = FastAPI(
        title="CIPHER Cybercrime Investigation and Intelligence Network",
        description=(
            "Case registry and digital-evidence custody metadata API. "
            "Evidence files are not stored."
        ),
        version="0.4.0",
        docs_url="/docs" if runtime.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if runtime.enable_docs else None,
        lifespan=_lifespan,
    )
    app.state.database = database
    auth_dependency = require_api_key(runtime.api_token, runtime.audit_hmac_key)
    router = APIRouter(prefix="/api/v1", dependencies=[Depends(auth_dependency)])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(NotFound)
    async def not_found_handler(_request: Request, exc: NotFound):
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(Conflict)
    async def conflict_handler(_request: Request, exc: Conflict):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(IntegrityFailure)
    async def integrity_handler(_request: Request, exc: IntegrityFailure):
        logger.error("A custody-history integrity check failed")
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

    @app.get("/healthz", tags=["health"])
    def healthz():
        if not runtime.is_security_configured:
            raise HTTPException(status_code=503, detail="Service security is not configured")
        try:
            database.ping()
        except sqlite3.Error:
            logger.exception("Database health check failed")
            raise HTTPException(status_code=503, detail="Database is unavailable") from None
        return {"status": "ok"}

    @router.post("/cases", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
    def create_case(payload: CaseCreate):
        return database.create_case(payload.model_dump())

    @router.get("/cases", response_model=list[CaseResponse])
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

    @router.get("/cases/{case_id}", response_model=CaseResponse)
    def get_case(case_id: str):
        return database.get_case(case_id)

    @router.patch("/cases/{case_id}", response_model=CaseResponse)
    def update_case(case_id: str, payload: CaseUpdate):
        changes = payload.model_dump(exclude_unset=True, exclude_none=True)
        return database.update_case(case_id, changes)

    @router.post(
        "/cases/{case_id}/evidence",
        response_model=EvidenceResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def register_evidence(case_id: str, payload: EvidenceCreate):
        return database.create_evidence(case_id, payload.model_dump())

    @router.get("/cases/{case_id}/evidence", response_model=list[EvidenceResponse])
    def list_evidence(
        case_id: str,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        q: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
        reference: Annotated[str | None, Query(min_length=3, max_length=64)] = None,
        sha256_digest: Annotated[
            str | None, Query(pattern=r"^[A-Fa-f0-9]{64}$")
        ] = None,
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
    )
    def transfer_custody(evidence_id: str, payload: CustodyTransferCreate):
        return database.add_custody_transfer(evidence_id, payload.model_dump())

    @router.get("/evidence/{evidence_id}/custody-chain", response_model=CustodyChainResponse)
    def get_custody_chain(evidence_id: str):
        return database.get_custody_chain(evidence_id)

    app.include_router(router)
    return app


app = create_app()
