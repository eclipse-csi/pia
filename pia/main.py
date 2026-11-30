"""API endpoints for PIA."""

import asyncio
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from typing import Annotated, Any, NoReturn

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_PLAIN_0_0_4, generate_latest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from starlette.requests import ClientDisconnect

from . import __version__, dependencytrack, metrics, oidc
from .config import Settings
from .metrics import RejectionReason, UploadOutcome
from .models import (
    DependencyTrackProject,
    DependencyTrackUploadPayload,
    EclipseFoundationProject,
    PiaUploadPayload,
    PiaUploadResponse,
    Workload,
    find_dt_project,
    find_workload_by_claims,
    is_issuer_known,
    verify_workload_claims,
)

request_id: ContextVar[str] = ContextVar("request_id", default="-")
"""ID of the HTTP request being handled, set by `assign_request_id`."""

_default_record_factory = logging.getLogRecordFactory()


def _record_factory(*args, **kwargs) -> logging.LogRecord:
    """Stamp every log record with the current request ID.

    A record factory (rather than a handler filter) makes the attribute
    available to any handler, including pytest's caplog. Outside a request,
    e.g. at startup, the ID is "-".
    """
    record = _default_record_factory(*args, **kwargs)
    record.request_id = request_id.get()
    return record


# Configure logging
logging.setLogRecordFactory(_record_factory)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(request_id)s - %(message)s",
)
logger = logging.getLogger(__name__)

ISSUE_TRACKER_URL = "https://github.com/eclipse-csi/pia/issues"
"""Pointer included in rejection responses, so callers can ask for a change."""

UPLOAD_PATH = "/v1/upload/sbom"

UPLOAD_STATUSES = ("200", "401", "422", "500", "502", metrics.DISCONNECTED_STATUS)
"""Statuses `upload_sbom` is known to produce, pre-created at startup.

200 success, 401 from `_401`, 422 from request validation, 502 when
DependencyTrack is unreachable, 500 for an unparseable DependencyTrack
response or an unhandled exception. Statuses relayed from DependencyTrack are
open-ended and get their series on first use."""


# Load settings
settings = Settings()
logger.info("PIA application settings loaded successfully")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database engine, session factory, and metric series."""
    engine = create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_recycle=1800,
    )
    app.state.session_factory = sessionmaker(bind=engine)
    logger.info("Database engine and session factory initialized")
    initialize_metrics(app.state.session_factory)
    yield
    # Release pooled connections at shutdown.
    engine.dispose()


# Create app
app = FastAPI(
    title="Project Identity Authority (PIA)",
    description="OIDC-based authentication broker for Eclipse Foundation projects",
    version=__version__,
    lifespan=lifespan,
)
logger.info("PIA application initialized successfully")


@app.exception_handler(RequestValidationError)
async def request_validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return 422 like FastAPI's default handler, minus the offending input.

    The default echoes each error's `input`, which for a body sent without a
    JSON Content-Type is the raw request bytes: non-UTF-8 bytes crash
    `jsonable_encoder` (500), and any body is reflected back in full, all
    before authentication. `type`, `loc` and `msg` are enough to fix a request.

    Upstream: https://github.com/fastapi/fastapi/discussions/11923
    """
    errors = [{k: v for k, v in e.items() if k != "input"} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})


@app.middleware("http")
async def record_http_metrics(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Count and time every HTTP request, labeled by matched route template."""
    # Default to 500: an unhandled endpoint exception is turned into a 500 by
    # `assign_request_id`, which wraps *outside* this middleware, so here is
    # the only place that outcome can be recorded. Binding it before the `try`
    # (rather than in an `except`) also covers any BaseException that is not
    # caught below.
    status_label: str | int = 500
    start = time.perf_counter()
    try:
        response = await call_next(request)
        status_label = response.status_code
        return response
    except (ClientDisconnect, asyncio.CancelledError):
        # ClientDisconnect: the client hung up while the body was being read.
        # CancelledError: the ASGI task was cancelled under us, e.g. on server
        # shutdown. Either way no response was produced, but neither is a
        # server fault, so keep them out of the 5xx rate an SLO alert watches.
        status_label = metrics.DISCONNECTED_STATUS
        raise
    finally:
        duration = time.perf_counter() - start
        # The router writes the matched route into the live scope dict, so it
        # is only readable once the request has been handled.
        route = request.scope.get("route")
        path = route.path if route else metrics.UNMATCHED_PATH
        # The raw method is caller-controlled; see metrics.method_label.
        method = metrics.method_label(request.method)
        metrics.HTTP_REQUESTS.labels(
            method=method, path=path, status=str(status_label)
        ).inc()
        metrics.HTTP_REQUEST_DURATION.labels(method=method, path=path).observe(duration)


# Registered after `record_http_metrics`, so it wraps it and its ID covers all
# logs of the request. NOTE: uvicorn's access log does not carry the ID.
@app.middleware("http")
async def assign_request_id(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Assign a request ID for log correlation and return it as X-Request-ID.

    The ID is always generated here, never taken from an inbound header, which
    would let callers spoof IDs or inject into logs.
    """
    rid = uuid.uuid4().hex[:16]
    token = request_id.set(rid)
    try:
        try:
            response = await call_next(request)
        except ClientDisconnect:
            # No one to respond to, and not a server fault; see
            # record_http_metrics.
            raise
        except Exception:
            # Handled here rather than by ServerErrorMiddleware (outside this
            # one), so that the traceback and the 500 both carry the ID.
            logger.exception("Unhandled exception")
            response = PlainTextResponse("Internal Server Error", status_code=500)
        response.headers["X-Request-ID"] = rid
        return response
    finally:
        request_id.reset(token)


def initialize_metrics(session_factory: sessionmaker) -> None:
    """Initialize metric series to 0, see `metrics.initialize_series`.

    Database-independent series first, so that an unreachable database only
    costs the per-project series. It must not fail startup.
    """
    metrics.initialize_series(routes={("POST", UPLOAD_PATH): UPLOAD_STATUSES})
    try:
        with session_factory() as session:
            ef_project_ids = session.scalars(select(EclipseFoundationProject.id)).all()
            dt_projects = session.execute(
                select(
                    DependencyTrackProject.ef_project_id, DependencyTrackProject.name
                )
            ).all()
    except SQLAlchemyError as e:
        logger.warning(f"Could not pre-create per-project metric series: {e!a}")
        return
    metrics.initialize_series(
        ef_project_ids=ef_project_ids,
        dt_projects=[(ef_project_id, name) for ef_project_id, name in dt_projects],
    )
    logger.info(
        f"Metric series pre-created for {len(ef_project_ids)} projects "
        f"and {len(dt_projects)} DependencyTrack projects"
    )


def get_session(request: Request):
    """FastAPI dependency yielding a database session.

    A new Session is created per request and closed when the request finishes.
    """
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def _401(msg: str, reason: RejectionReason) -> NoReturn:
    """Count the rejection and return 401.

    The `reason` label is typed as a Literal so mypy rejects any value outside
    the declared set, keeping the metric's cardinality bounded by construction.
    """
    metrics.UPLOAD_REJECTIONS.labels(reason=reason).inc()
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=msg,
    )


LOGGED_CLAIMS = (
    "iss",
    "sub",
    # GitHub
    "repository",
    "repository_owner_id",
    "workflow_ref",
    "event_name",
    "ref",
    # GitLab
    "project_path",
    "project_id",
    "namespace_path",
    "namespace_id",
    "pipeline_source",
    "ci_config_ref_uri",
    "ref_protected",
)
"""Claims identifying a workload, logged when no registered workload matches.

An allowlist keeps personal data (e.g. GitHub `actor`, GitLab `user_login` and
`user_email`) and noise out of logs.
"""


def _claims_summary(claims: dict) -> str:
    """Format the LOGGED_CLAIMS present in `claims`, escaped for logging.

    Claim values are signed by the issuer, but chosen in part by whoever
    triggers the workload (e.g. a branch name in `ref`), so they are escaped.
    """
    return ", ".join(f"{k}={claims[k]!a}" for k in LOGGED_CLAIMS if k in claims)


def _record_upload(
    workload: Workload,
    product_name: str,
    outcome: UploadOutcome,
) -> None:
    """Count an upload attempt for an authenticated workload."""
    metrics.SBOM_UPLOADS.labels(
        ef_project_id=workload.ef_project_id,
        product_name=product_name,
        outcome=outcome,
    ).inc()


# `authenticate` and `upload_sbom` are plain `def` on purpose: they do blocking
# I/O (DB queries, OIDC discovery and JWKS fetches, DependencyTrack upload), so
# FastAPI must run them in its threadpool. As `async def` they would run on the
# event loop and a single slow issuer would stall every request, including
# /livez. See "Future Work" in docs/DESIGN.md for the
# preferred async refactor.
def authenticate(
    authorization: Annotated[str, Header()],
    session: Annotated[Session, Depends(get_session)],
) -> Workload:
    """Authenticate request via OIDC Bearer token, return matched Workload.

    Implements authentication flow from DESIGN.md section 3.1.1.
    Token must be provided as Bearer token in Authorization header (RFC6750).
    """
    logger.info("Received SBOM upload request")

    # Extract Bearer token from Authorization header
    if not authorization.startswith("Bearer "):
        _401("Invalid Authorization header format", "invalid_header")
    token = authorization[7:]  # Remove "Bearer " prefix

    # Extract issuer from unverified token
    try:
        unverified_claims = jwt.decode(
            token,
            options=dict(verify_signature=False, require=["iss"]),
        )
        # Unverified, may be any JSON type; is_issuer_known checks it
        unverified_issuer: Any = unverified_claims["iss"]
    except jwt.PyJWTError as e:
        logger.warning(f"Token decode failed: {e!a}")
        _401("Invalid token", "invalid_token")

    # Pre-verification check. The issuer URL from the unverified token is used
    # for OIDC discovery and JWKs requests. It MUST NOT be chosen freely by an
    # untrusted caller (CWE-918).
    # NOTE: Issuers that look like Jenkins are matched against registered
    # Jenkins workloads in the DB. This may be more costly than a pattern
    # match, but cannot be bypassed.
    if not is_issuer_known(session, unverified_issuer):
        logger.warning(f"Issuer {unverified_issuer!a} not allowed")
        _401("Issuer not allowed", "issuer_not_allowed")

    logger.info(f"Issuer {unverified_issuer!a} allowed")
    # Full token verification
    try:
        verified_claims = oidc.verify_token(
            token,
            unverified_issuer,
            settings.expected_audience,
        )
    except oidc.TokenVerificationError as e:
        logger.warning(f"Token verification failed: {e!a}")
        _401("Token verification failed", "verification_failed")

    logger.info("Token signature verified successfully")

    # Find workload by matching verified claims
    workload = find_workload_by_claims(session, verified_claims)
    if not workload:
        logger.warning(
            f"No matching workload found for token claims: "
            f"{_claims_summary(verified_claims)}"
        )
        _401("No matching workload found for token claims", "no_workload")

    logger.info(
        f"Matched workload (project={workload.ef_project_id}, "
        f"type={workload.type}, id={workload.id})"
    )

    # Workload-type-specific claim verification (e.g. GitHub event_name allowlist)
    reason = verify_workload_claims(workload, verified_claims)
    if reason:
        logger.warning(
            f"Token claims rejected for workload (project={workload.ef_project_id}, "
            f"id={workload.id}): {reason!a}"
        )
        # Include reason in response: at this point the caller is a registered
        # workload holding a verified token, and it needs to know which claim
        # was rejected to fix its workflow (or submit an issue).
        _401(
            f"Token claims rejected: {reason}. If this claim should be "
            f"accepted, file an issue at {ISSUE_TRACKER_URL}",
            "claims_rejected",
        )

    return workload


@app.get("/livez")
async def livez():
    """Kubernetes liveness probe."""
    return {"status": "ok"}


@app.get("/metrics")
async def get_metrics():
    """Prometheus scrape endpoint.

    Pins the 0.0.4 text format: prometheus_client's CONTENT_TYPE_LATEST now
    advertises version=1.0.0, and the scraper version is set by the Helm chart,
    not by us.
    """
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_PLAIN_0_0_4,
    )


@app.post(UPLOAD_PATH, status_code=status.HTTP_200_OK)
def upload_sbom(
    payload: PiaUploadPayload,
    workload: Annotated[Workload, Depends(authenticate)],
    session: Annotated[Session, Depends(get_session)],
):
    """Handle SBOM upload."""
    # Resolve DependencyTrack project (must share workload's ef_project_id)
    dt_project = find_dt_project(session, workload.ef_project_id, payload.product_name)
    if not dt_project:
        logger.warning(
            f"No DependencyTrack project {payload.product_name!a} found for "
            f"ef_project_id '{workload.ef_project_id}'"
        )
        # The requested product_name is caller-chosen and matched no registered
        # project, so it must not become a label value (unbounded cardinality).
        _record_upload(workload, metrics.UNREGISTERED_PRODUCT, "no_dt_project")
        _401("No matching DependencyTrack project found", "no_dt_project")

    # payload.bom is base64; derive the decoded size arithmetically rather than
    # decoding a multi-MB string just to measure it. Observed before the upload
    # so the size is recorded even when DependencyTrack rejects it.
    sbom_size = len(payload.bom) * 3 // 4
    metrics.SBOM_SIZE.observe(sbom_size)

    logger.info(
        f"Resolved DependencyTrack project '{dt_project.name}' "
        f"(parent_uuid={dt_project.parent_uuid}), uploading "
        f"version={payload.product_version!a}, is_latest={payload.is_latest}, "
        f"size={sbom_size}"
    )

    # Build DependencyTrack payload
    dt_payload = DependencyTrackUploadPayload(
        project_name=payload.product_name,
        project_version=payload.product_version,
        parent_uuid=dt_project.parent_uuid,
        is_latest=payload.is_latest,
        bom=payload.bom,
    )

    # Upload to DependencyTrack
    try:
        with metrics.DT_UPLOAD_DURATION.time():
            dt_response = dependencytrack.upload_sbom(
                str(settings.dependency_track_url),
                settings.dependency_track_api_key,
                dt_payload,
            )
    except dependencytrack.DependencyTrackError as e:
        logger.error(f"DependencyTrack upload failed: {e!a}")  # NOSONAR
        _record_upload(workload, dt_project.name, "dt_request_error")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to upload to DependencyTrack",
        ) from e

    # Relay DT failures verbatim; on success, return the polling URL the
    # publisher should query for processing status.
    if not dt_response.ok:
        # The body may echo caller-supplied SBOM content; escape and truncate.
        logger.warning(
            f"DependencyTrack rejected upload "
            f"(status={dt_response.status_code}, body={dt_response.content[:500]!a})"
        )
        _record_upload(workload, dt_project.name, "dt_http_error")
        return Response(
            content=dt_response.content,
            status_code=dt_response.status_code,
            media_type="application/json",
        )

    try:
        token = dt_response.json()["token"]
    except (ValueError, KeyError):
        # DT returned a 2xx with an unexpected body shape — the upload
        # likely landed, but we can't hand the publisher a polling URL.
        # Log full context and re-raise so FastAPI returns 500: a retry
        # is NOT safe (it would duplicate the SBOM in DT).
        logger.error(
            f"DependencyTrack returned unparseable success response "
            f"(status={dt_response.status_code}, body={dt_response.text!a})"
        )
        _record_upload(workload, dt_project.name, "dt_bad_response")
        raise

    _record_upload(workload, dt_project.name, "success")
    logger.info(
        f"SBOM uploaded (project='{dt_project.name}', "
        f"version={payload.product_version!a}, dt_token={token!a})"
    )

    dt_url = str(settings.dependency_track_url).rstrip("/")
    return PiaUploadResponse(
        polling_url=f"{dt_url}/token/{token}",  # type: ignore[arg-type]
    )
