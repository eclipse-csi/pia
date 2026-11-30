# PIA - Project Identity Authority

## 1. Overview

### 1.1 Purpose

PIA (Project Identity Authority) is an authentication broker for Eclipse
Foundation projects. It allows projects to publish artifacts, and to proof that
the artifact came from the project's build infrastructure, using OpenID Connect
(OIDC).

In the initial use case, described in this document, PIA serves as intermediary
between Eclipse build infrastructure (GitHub Actions, GitLab CI, Jenkins
Pipelines) and
the Eclipse DependencyTrack registry. This enables project-level access control
for SBOM uploads to DependencyTrack. Later, PIA may extend to other use cases that
benefit from this authentication.

### 1.2 Problem Statement

DependencyTrack lacks project-level access control:
- Any team with upload permissions can publish SBOMs for all projects
- Shared secrets management is complex and error-prone
- Workarounds exist but are restricted to GitHub Actions

### 1.3 Solution

PIA implements a "Trusted Publishing" architecture using OIDC to:
- Authenticate publishers using short-lived identity tokens
- Verify project ownership through Identity Provider claims
- Eliminate need for long-lived credentials and manual secrets management
  between build infrastructure and DependencyTrack
- Support multiple build platforms (GitHub Actions, GitLab CI, Jenkins,
  extensible to others)
- Provide a scalable architecture (extensible to other artifacts and registries)

## 2. Architecture

### 2.1 Components

```mermaid
sequenceDiagram
    participant Publisher as Publisher<br/>(GHA, GitLab CI, Jenkins Pipeline)
    participant IdP as Identity Provider<br/>(GitHub, GitLab, Jenkins Controller)
    participant PIA as PIA<br/>
    participant dp as DependencyTrack<br/>

    Publisher->>IdP: 1. Request ID token
    IdP->>Publisher: 2. Return ID token
    Publisher->>PIA: 3. Post SBOM + token
    PIA->>IdP: 4. Request OIDC config
    IdP->>PIA: 5. Return OIDC config
    PIA->>IdP: 6. Request JWKs
    IdP->>PIA: 7. Return JWKs
    PIA->>PIA: 8. Authenticate
    Note over PIA: - Verify token<br/>- Match claims with projects database
    PIA->>dp: 9. Upload SBOM
    dp-->>PIA: Success
    PIA-->>Publisher: Success
```

#### Publisher
- GitHub Actions workflow, GitLab CI pipeline or Jenkins Pipeline
- Generates SBOMs
- Requests identity token from its Identity Provider
- Sends SBOM + token to PIA

#### Identity Provider
- **GitHub**: Central OIDC provider (provided by GitHub)
- **GitLab**: Central OIDC provider of the Eclipse GitLab instance (managed by
  Eclipse Foundation)
- **Jenkins**: Per-instance OIDC Provider (enabled via plugin)
- Issues cryptographically signed JWT tokens with claims about publisher identity
- Serves OIDC configuration and public keys from well known location

#### PIA
- Provides REST API for SBOM upload
- Verifies identity tokens using OIDC discovery protocol
- Authenticates SBOM based on OIDC claims and internal projects database
- Publishes SBOM to DependencyTrack on behalf of authenticated projects

#### DependencyTrack
- Receives SBOM from PIA after successful authentication

### 2.2 Trust Relationships

1. **Identity Provider** trusts **Publisher** because:
   - Each GitHub Publisher has a built-in auth token for the central GitHub
     Identity Provider (managed by GitHub)
   - Each GitLab Publisher can request an ID token from the central Eclipse
     GitLab Identity Provider (managed by Eclipse Foundation)
   - Each Jenkins Publisher has its own Identity Provider running on the same
     Jenkins instance (managed by Eclipse Foundation)
2. **PIA** trusts **Identity Provider** because PIA has a projects database for
   Identity Provider (issuer) URLs (managed by Eclipse Foundation)
3. **DependencyTrack** trusts **PIA** because PIA has an auth token for
   the DependencyTrack API (managed by Eclipse Foundation)

## 3. Authentication Flow

### 3.1 Detailed Flow

1. **Token Request**: Publisher requests ID token from Identity Provider

   - GitHub: Uses `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`
   - GitLab: Uses the `id_tokens` keyword of the job, which exposes the token
     as an environment variable
   - Jenkins: Uses credentials binding plugin with pre-configured credential

2. **Token Issuance**: Identity Provider returns JWT with minimal required claims:

   - `iss`: Issuer URL (identifies Identity Provider)
   - `exp`: Expiration timestamp
   - `iat`: Issued At timestamp
   - `aud`: Audience (must match PIA's expected audience)
   - Platform-specific:
     - GitHub: `repository`, `repository_owner`, `repository_owner_id` identify
       the publishing repository
     - GitLab: `project_path`, `project_id` identify the publishing project
     - Jenkins: `iss` identifies the project via URL path

3. **Publish Request**: Publisher sends POST request to PIA:

   - `Authorization` header: Bearer token containing OIDC token (RFC6750)
   - `product_name`: Name of product for which the SBOM is produced. This field
     is required by DependencyTrack to aggregate SBOMs by product within a
     project. We ask the Publisher to provide it, so that we don't have to
     parse the SBOM (see `metadata.component.name`).
   - `product_version`: Version of product for which the SBOM was produced.
     This field is required by DependencyTrack. We ask the Publisher to
     provide it, so that we don't have to parse the SBOM (see
     `metadata.component.version`).
   - `bom`: Base64-encoded CycloneDX JSON SBOM
   - `is_latest`: Whether this SBOM should be marked as the latest version in
     DependencyTrack (optional, default: `true`)

4. **Token Verification and Authentication**: PIA verifies POST data token

   - see 3.1.1. Token Verification and Authentication Flow

5. **DependencyTrack Project Resolution**: PIA looks up the DependencyTrack
   project by matching `name` with `product_name` from the POST data, where the
   DependencyTrack project shares the same `ef_project_id` as the authenticated
   workload. This provides the `dt_parent_uuid` for the DependencyTrack upload.

6. **SBOM Publishing**: PIA sends upload request to DependencyTrack:

   - `Content-Type`: `application/json`
   - `X-Api-Key`: Use internally stored DependencyTrack access token
   - `projectName`: Use `product_name` from POST data
   - `projectVersion`: Use `product_version` from POST data.
   - `parentUUID`: Use `parent_uuid` from matched DependencyTrack project
   - `autoCreate`: `true` (creates new subcategory for new `projectName`)
   - `isLatest`: Use `is_latest` from POST data
   - `bom`: Use `bom` from POST data

#### 3.1.1 Token Verification and Authentication Flow

1. Basic POST Data Validation
   1. Validate basic POST data schema
2. Issuer Validation
   1. Decode token without any verification
   2. Extract issuer
   3. Verify issuer is known
      - GitHub: Full match: `https://token.actions.githubusercontent.com`
      - GitLab: Full match: `https://gitlab.eclipse.org`
      - Jenkins: Full match against the `issuer` of a Jenkins workload already
        registered in the workload database.
3. Token Key Discovery
   1. Fetch OIDC configuration from `{issuer}/.well-known/openid-configuration`
      (max. 1 MiB, 10s per-read timeout, redirects are not followed)
   2. Extract `jwks_uri` from configuration and verify it is a path under
      `{issuer}/` (string prefix match, no URL parsing)
   3. Fetch public keys from `jwks_uri` (max. 1 MiB, 10s per-read timeout,
      redirects are not followed)
   4. Match key using `kid` claim from token header
4. Token Validation and Signature Verification
   1. Verify generally required claims are present
   2. Verify token issued at time and expiry
   3. Verify audience matches expected value
   4. Verify signature using RSA256
5. Workload Matching
   1. Find workload type by issuer
   2. Find workload by matching verified token claims against workload database:
      - GitHub: match `repo_owner`, `repo_name`, `repo_owner_id`
      - GitLab: match `project_path`, `project_id` (not `job_project_*`, see
        `P-WORKLOAD-BIND` in the [threat model](../threat-model.md))
      - Jenkins: match `issuer`. (repeats step 2.3, with different semantics: there we
        check the *unverified* issuer URL to prevent arbitrary requests in steps 3 and 4;
        here we authenticate a workload based on verified token claims)
6. Workload-Specific Claim Verification
   - GitHub: `event_name` must be in the allowlist
     `{push, workflow_dispatch, release, schedule}`, i.e. events that only a
     maintainer can cause. Excludes triggers that can be indirectly driven by
     non-maintainers (`pull_request_target`, `workflow_run`, `issue_comment`, …).
   - GitLab: `pipeline_source` must be in the allowlist `{push, web, schedule, api}`,
     i.e. pipelines that only a committer can cause. `api` is allowed because
     a token that can create one can already push commits; `trigger` is
     excluded because a trigger token cannot push and is meant to be shared
     outside the project. Also excludes `external_pull_request_event`,
     `merge_request_event`, … (see `P-WORKLOAD-BIND` in the
     [threat model](../threat-model.md)).
   - Jenkins: no additional checks.

## 4. API Design

### 4.1 Endpoints

#### POST /v1/upload/sbom

Accepts sbom uploads with OIDC authentication.

**Request Headers:**
```
Authorization: Bearer <JWT ID token>
Content-Type: application/json
```

**Request Body:**
```json
{
  "product_name": "string",         // Eclipse product name
  "product_version": "string",      // Eclipse product version
  "bom": "string",                  // CycloneDX JSON SBOM (base64-encoded)
  "is_latest": true                 // Mark as latest version in DependencyTrack (optional, default: true)
}
```

**Response:**
- `200 OK`: SBOM accepted by DependencyTrack. Body provides the URL the
  publisher should poll for processing status:
  ```json
  {
    "polling_url": "https://sbom.eclipse.org/api/v1/bom/token/<token>"
  }
  ```
- `401 Unauthorized`:
  - Invalid Authorization header format
  - Invalid token
  - Expired token
  - Token verification error
  - Issuer not allowed
  - No matching workload found for token claims
  - No matching DependencyTrack project found
- `422 Unprocessable Entity`: Missing Authorization header, invalid JSON or
  malformed payload fields (see §5.3)
- `502`: DependencyTrack upload request failed
- `*`: Relay DependencyTrack status code and body verbatim (non-2xx)

#### GET /livez

Kubernetes liveness probe. Returns `200 OK` with `{"status": "ok"}`.

#### GET /metrics

Prometheus scrape endpoint, served on the application port and
unauthenticated. Returns the Prometheus text exposition format
(`text/plain; version=0.0.4; charset=utf-8`). The ingress does not route it
publicly. See section 5.4 for the metric inventory.


### 4.2 Settings

PIA requires settings for:

1. **Application**: Loaded from environment variables with `PIA_` prefix:
    - `PIA_DEPENDENCY_TRACK_API_KEY`: DependencyTrack API key (required)
    - `PIA_DATABASE_URL`: PostgreSQL connection string (required)
    - `PIA_DEPENDENCY_TRACK_URL`: DependencyTrack SBOM upload URL
      (default: `https://sbom.eclipse.org/api/v1/bom`)
    - `PIA_EXPECTED_AUDIENCE`: Expected audience for OIDC tokens
      (default: `pia.eclipse.org`)

2. **Database**: PostgreSQL database storing Eclipse Foundation projects,
    workloads, and DependencyTrack projects. See section 4.3 for the data model.


### 4.3 Data Model

#### EclipseFoundationProject
An Eclipse Foundation project. Groups workloads and DependencyTrack projects.
Uses the Eclipse project identifier directly as primary key. Foreign keys
referencing this table use `ON UPDATE CASCADE` to propagate project ID changes.

**Uniqueness:** `PRIMARY KEY(id)`.

| Column | Type | Notes |
|--------|------|-------|
| `id` | String PK | Eclipse project identifier (e.g. `technology.foo`) |

#### Workload (base, polymorphic)
A CI/CD entity that can upload SBOMs. Uses joined-table inheritance with a
`type` discriminator column.

| Column | Type | Notes |
|--------|------|-------|
| `id` | Serial PK | |
| `ef_project_id` | FK → eclipse_foundation_projects.id | |
| `type` | String | Discriminator: `github`, `gitlab` or `jenkins` |

#### GitHubWorkload (extends Workload)
Issuer is always `https://token.actions.githubusercontent.com` (constant, not
stored).

**Uniqueness:** `UNIQUE(repo_name, repo_owner, repo_owner_id)`

| Column | Type | Notes |
|--------|------|-------|
| `id` | FK → workloads.id | |
| `repo_name` | String | Repository name (e.g. `my-repo`) |
| `repo_owner` | String | Repository owner (e.g. `eclipse-foo`) |
| `repo_owner_id` | String | GitHub numeric owner ID |

#### GitLabWorkload (extends Workload)
Issuer is always `https://gitlab.eclipse.org` (constant, not stored).

**Uniqueness:** `UNIQUE(project_path, project_id)`

| Column | Type | Notes |
|--------|------|-------|
| `id` | FK → workloads.id | |
| `project_path` | String | Full project path incl. groups (e.g. `eclipse/foo/bar`) |
| `project_id` | String | GitLab numeric project ID (never reused) |

#### JenkinsWorkload (extends Workload)
Each Jenkins workload has a distinct issuer URL.

**Uniqueness:** `UNIQUE(issuer)`

| Column | Type | Notes |
|--------|------|-------|
| `id` | FK → workloads.id | |
| `issuer` | String | OIDC issuer URL (e.g. `https://ci.eclipse.org/<name>/oidc`) |

#### DependencyTrackProject
A DependencyTrack target for SBOM uploads.

**Uniqueness:**
- `UNIQUE(ef_project_id, name)`
- `UNIQUE(name, parent_uuid)`

| Column | Type | Notes |
|--------|------|-------|
| `id` | Serial PK | |
| `ef_project_id` | FK → eclipse_foundation_projects.id | |
| `name` | String | DependencyTrack project name (matched against `product_name` in upload payload) |
| `parent_uuid` | String | DependencyTrack parent project UUID |

#### Authorization Boundary

The Eclipse Foundation project id is the authorization boundary. Any workload
can upload SBOMs for any DependencyTrack project that shares the same Eclipse
Foundation project id.

A workload identity — a GitHub repository (`repo_owner`, `repo_name`,
`repo_owner_id`), a GitLab project (`project_path`, `project_id`) or a Jenkins
`issuer` — belongs to **exactly one** Eclipse
Foundation project. This is enforced by the workload uniqueness constraints.
Within that scope the target DependencyTrack project is selected by
`product_name`, and `UNIQUE(ef_project_id, name)` makes that selection
unambiguous, while `UNIQUE(name, parent_uuid)` keeps each physical DependencyTrack
project bound to a single EF project.

## 5. Implementation Details

### 5.1 Technology Stack

- **Web Framework**: FastAPI (modern, has built-in model validation and API documentation)
- **Database**: PostgreSQL with SQLAlchemy ORM, `psycopg` (v3), and Alembic for schema migrations
- **HTTP Client**: `requests` for OIDC discovery and DependencyTrack API calls
- **JWT Library**: `PyJWT` with `cryptography` support
  - Handles token parsing, validation, and signature verification
  - Includes `PyJWKClient` for JWKS key fetching
- **CLI**: `click`
- **Metrics**: `prometheus_client` (official Prometheus Python client)
- **Testing**: `pytest`
- **Linting**: `ruff`
- **Python Project Management**: `uv`

### 5.2 Core Modules

- `main.py`: FastAPI app with:
  - Application settings management
  - Upload SBOM API endpoint implementing full authentication and
    DependencyTrack upload flow (section 3.1, items 4. through 6.)
- `models.py`: Data models:
  - SQLAlchemy declarative `Base`
  - SQLAlchemy ORM models: `EclipseFoundationProject`, `Workload`,
    `GitHubWorkload`, `GitLabWorkload`, `JenkinsWorkload`,
    `DependencyTrackProject`
    (see section 4.3)
  - Pydantic request models: `PiaUploadPayload`, `DependencyTrackUploadPayload`
- `oidc.py`: OIDC token validation and signature verification using PyJWT
- `dependencytrack.py`: DependencyTrack API upload client for SBOMs
- `metrics.py`: Prometheus metric definitions (see section 5.4)
- `cli.py`: Management CLI for registering Workloads and DependencyTrackProjects
  (see section 5.5)

### 5.3 Error Handling

- **Settings Errors**: Fail fast at startup with clear error

- **Authentication Errors**:
  - 422 for malformed POST data: the payload model is strict (no type
    coercion), and `product_name` and `product_version` must be non-empty and
    printable; `bom` content is left to DependencyTrack
  - 401 for unknown or malformed issuer, token verification errors, no
    matching workload found for verified token claims, or no matching
    DependencyTrack project for the workload's `ef_project_id`
  - Token claims used for matching (`iss`, GitHub `repository` and
    `repository_owner_id`, GitLab `project_path` and `project_id`) must be
    printable strings before they are compared or used in a database query; a
    claim that is not is treated as no match

- **DependencyTrack Upload Errors**: 502, if upload fails with an error, or HTTP
    status code from DependencyTrack

### 5.4 Logging and Monitoring

Log important events:
- Settings re-load
- Client connects
- Token verifications
- DependencyTrack uploads
- Errors

Metrics are exposed in Prometheus text format at `GET /metrics` on the
application port, unauthenticated. The endpoint is not routed publicly by the
ingress; Prometheus scrapes it cluster-internally.

| Metric | Type | Labels | Purpose |
|--------|------|--------|---------|
| `pia_http_requests_total` | counter | `method`, `path`, `status` | Request volume and error rate |
| `pia_http_request_duration_seconds` | histogram | `method`, `path` | Total API response time |
| `pia_upload_rejections_total` | counter | `reason` | Why uploads are rejected with 401 |
| `pia_token_verification_duration_seconds` | histogram | — | Token verification time |
| `pia_oidc_fetch_duration_seconds` | histogram | `phase` (`discovery`, `jwks`) | Baseline for the OIDC/JWKS caching in section 10 |
| `pia_dependencytrack_upload_duration_seconds` | histogram | — | DependencyTrack upload time |
| `pia_sbom_uploads_total` | counter | `ef_project_id`, `product_name`, `outcome` | Uploads per product and their outcome |
| `pia_sbom_size_bytes` | histogram | — | Decoded SBOM size |
| `pia_build_info` | info | `version` | Deployed version |

`prometheus_client` additionally exports its default `process_*` (Linux only),
`python_gc_*`, and `python_info` collectors.

There is deliberately no `success` value on `pia_upload_rejections_total`: the
`_401` helper is also reached *after* authentication succeeds (when no
DependencyTrack project matches), so a success counter on the same metric would
double-count. Use `pia_http_requests_total` as the denominator and
`pia_sbom_uploads_total{outcome="success"}` as the success rate.

**Series initialization.** At startup, `main.initialize_metrics` initializes
every known label combination to 0: all rejection reasons, the upload route
with its known statuses, and every outcome for every registered project and
DependencyTrack project. This fixes an undercount of 1 per series and app
restart in Prometheus `rate()`/`increase()`, as per [Prometheus best
practice](https://prometheus.io/docs/practices/instrumentation/#avoid-missing-metrics).
Dashboards should count over a range with `increase()`, which handles replaced
pods and counter resets, rather than by subtracting a counter from its `offset`
value.

**Label cardinality.** Every label value comes from a fixed set or from a
database row, never from unvalidated request input:

- `path` is the matched route template, never the raw request path. Requests
  matching no route collapse to `<unmatched>`.
- `method` is checked against the standard HTTP methods and otherwise collapses
  to `<other>`. The middleware sees the method before any routing or method
  validation, and the HTTP parser accepts any token as a method, so the raw
  value would let an unauthenticated request mint a permanent series.
- `status` is the response status, or `<disconnected>` when no response was
  produced because the client hung up or the request was cancelled, so an abort
  outside our control does not inflate the 5xx rate.
- `reason` and `outcome` are `Literal` types in `pia/metrics.py`, so mypy
  rejects any value outside the declared set — a new rejection path cannot
  silently widen the metric.
- `product_name` is only labeled with a name that resolved to a
  `DependencyTrackProject` row. Uploads rejected before that resolution are
  labeled `_unregistered`, because the requested name is caller-controlled.
- `product_version` is deliberately **not** a label: a new version per release
  or per commit is unbounded. DependencyTrack is the authoritative index by
  version.
- Client IP is deliberately **not** a label, for the same reason (GitHub
  Actions runners egress from rotating address ranges). Per-IP data is
  available in the reverse proxy's access log.

**Single worker.** Metrics live in `prometheus_client`'s default in-process
registry. The container runs one uvicorn worker (see the Dockerfile `CMD`);
running with `--workers` would require `prometheus_client`'s multiprocess mode.
Scaling across pods is unaffected — Prometheus aggregates over scrape targets.

### 5.5 CLI Tool

PIA includes a management CLI (`pia`) for managing project authorizations. It is
installed as a console entry point via `pyproject.toml` and connects to the DB
using the `PIA_DATABASE_URL` environment variable, e.g.
`postgresql://user:secret@1.2.3.4:5432/pia`.

#### `pia sync`

Reconciles the whole authorization state to match a curated projects file. The
file lists Eclipse Foundation projects, each with a flat list of workload URLs
(GitHub repo, GitLab project or Jenkins instance URL — classified by host) and
a single DependencyTrack project with its products. `sync` resolves the
external data (GitHub owner ids, GitLab project ids, DependencyTrack child
UUIDs), diffs the desired state against the database, prints a plan, and
applies it so the database matches the file.

Example projects file:

```yaml
projects:
  - id: technology.foo
    workloads:
      - https://github.com/eclipse-foo/repo
      - https://gitlab.eclipse.org/eclipse/foo/repo
      - https://ci.eclipse.org/foo
    dependency_track:
      project: "Eclipse Foo"
      products:
        - foo-server
        - foo-cli
```

Every DependencyTrack name in the file — projects and products alike — must be
globally unique, and `sync` rejects a file that repeats one. PIA creates these
projects without a version, and DependencyTrack refuses a `(name, version)` that
already exists *regardless of parent*, so two projects each naming a product
`cli` could never both be provisioned. Global uniqueness also makes the Eclipse
Foundation project to DependencyTrack project mapping 1:1: the file structure
gives one DependencyTrack project per Eclipse project, this rule gives one
Eclipse project per DependencyTrack project.

A GitLab project URL must use the project's canonical path (as GitLab displays
it): `sync` looks the project up via the GitLab API, which is case-insensitive,
and rejects the file if the returned `path_with_namespace` differs. The stored
path is compared verbatim against the token's `project_path` claim on upload.

#### `pia create-dt-projects`

Ensures the DependencyTrack project and products of every Eclipse Foundation
project in the curated file exist on DependencyTrack, creating any missing
root/child projects. This is a provisioning step only — it does **not** touch the
PIA database — so run it before `pia sync` whenever a file introduces new
DependencyTrack targets.

## 6. Security Considerations

PIA's security contract — what it assumes about its environment, callers and
peers, which properties it guarantees, which it deliberately does not, and what
operators and publishers own — is maintained in the
[threat model](../threat-model.md) at the repository root, together with its
machine-readable companions `threat-model.yaml` and `threat-model.json`.
Inbound findings are triaged against it (see its §1.1 quick-start and §1.17).

## 7. Platform-Specific Details

### 7.1 GitHub Actions

**Identity Provider**:
- Issuer: `https://token.actions.githubusercontent.com`
- OIDC config path: `/.well-known/openid-configuration`

**Verified Claims**:
- `repository_owner_id`: GitHub numeric owner ID
- `repository`: In the form `{repo_owner}/{repo_name}`

**Example Publisher workflow**:
```yaml
jobs:
  publish:
    permissions:
      id-token: write
    steps:
      - name: Get ID token
        id: token
        run: |
            ID_TOKEN=$(curl \
                -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
                "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=pia.eclipse.org")

            echo "ID_TOKEN=$ID_TOKEN" >> $GITHUB_OUTPUT

      - name: Publish SBOM
        run: |
          curl -X POST https://pia.eclipse.org/v1/upload/sbom \
            -H "Authorization: Bearer ${{ steps.token.outputs.ID_TOKEN }}" \
            -H "Content-Type: application/json" \
            -d '{"product_name": "...", "product_version": "...", "bom": "..."}'
```

### 7.2 Jenkins

**Identity Providers (one per project)**:
- Issuer: `https://ci.eclipse.org/<PROJECT NAME>/oidc`
- OIDC config path: `/.well-known/openid-configuration`

**Verified Claims**:
- `iss`: The issuer URL identifies the project (e.g.
  `https://ci.eclipse.org/eclipse-baz/oidc` identifies project Eclipse Baz).
  No additional claims required.

**Publisher Setup**:
- Install plugins: `oidc-provider`, `credentials-binding`
- Configure per-project Jenkins instance URL
- Create `id-token` credential
  - Set `GLOBAL` scope, to make tokens available to jobs
  - Set audience, to prevent cross-service token replay

**Example Publisher Credential Setup**:
```yaml
credentials:
  system:
    domainCredentials:
    - credentials:
      - idToken:
          id: id-token
          scope: GLOBAL
          audience: pia.eclipse.org
```

**Example Publisher Pipeline**:
```groovy
pipeline {
    agent any
    environment {
        ID_TOKEN = credentials('id-token')
    }
    stages {
        stage('Publish') {
            steps {
                sh '''
                  curl -X POST https://pia.eclipse.org/v1/upload/sbom \
                    -H "Authorization: Bearer ${ID_TOKEN}" \
                    -H "Content-Type: application/json" \
                    -d '{"product_name": "...", "product_version": "...", "bom": "..."}'
                '''
            }
        }
    }
}
```

### 7.3 Eclipse GitLab CI

**Identity Provider**:
- Issuer: `https://gitlab.eclipse.org` (one central provider for all GitLab
  workloads, run by the Eclipse Foundation)
- OIDC config path: `/.well-known/openid-configuration`

**Verified Claims**:
- `project_path`: Full path of the project including its groups, e.g.
  `eclipse/foo/bar`
- `project_id`: GitLab numeric project ID, never reused by GitLab
- `pipeline_source`: Must be in the allowlist `{push, web, schedule, api}`

**Example Publisher pipeline** (`.gitlab-ci.yml`):
```yaml
publish-sbom:
  id_tokens:
    PIA_ID_TOKEN:
      aud: pia.eclipse.org
  script:
    - |
      curl -X POST https://pia.eclipse.org/v1/upload/sbom \
        -H "Authorization: Bearer ${PIA_ID_TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{"product_name": "...", "product_version": "...", "bom": "..."}'
```

## 8. Deployment

### 8.1 Environment

- Python 3.13.2+
- Production ASGI server (e.g., uvicorn)
- Reverse proxy for TLS termination and rate limiting
- Container deployment

### 8.2 Settings

Settings via:
1. PostgreSQL database for Eclipse Foundation projects, workloads, and DependencyTrack projects (see section 4.3)
2. Environment variables (with `PIA_` prefix) for application settings

Required environment variables:
```bash
PIA_DEPENDENCY_TRACK_API_KEY=<your-api-key>
PIA_DATABASE_URL=postgresql://user:pass@host:5432/pia
PIA_DEPENDENCY_TRACK_URL=https://sbom.eclipse.org/api/v1/bom  # optional, has default
PIA_EXPECTED_AUDIENCE=pia.eclipse.org  # optional, has default
```

### 8.3 Scalability

- Stateless: Can run multiple instances behind load balancer
- Rate limiting per project/IP at reverse proxy level, if needed
- Async processing, if needed

## 9. Testing Strategy

### 9.1. Unit Tests

- Settings loading and validation (pydantic-settings)
- Model validation (pydantic models)
- Token verification and authentication logic with test tokens
- Error handling paths

### 9.2. Integration tests
- FastAPI endpoints using httpx async test client
- DependencyTrack upload with mock server

## 10. Future Work

- Add caching for oidc config and jwks. `verify_token` fetches both on every
  request; `pia_oidc_fetch_duration_seconds{phase}` gives the per-phase
  before/after baseline.
- Refactor authentication and upload to async I/O with deadlines (e.g.
  `httpx.AsyncClient` under `asyncio.timeout`), instead of blocking I/O in the
  threadpool. PIA currently does not prevent slow retrieval attacks: the 10s
  timeout on OIDC discovery and JWKS requests applies per socket read, and the
  deadline is only checked between reads of body data. Reads of response
  headers, chunked framing (chunk-size lines, extensions, trailers) and the TLS
  handshake are bounded only per read, so an issuer can hold a worker
  indefinitely by trickling them. Only a registered issuer can exploit this,
  since PIA only fetches from known issuers. An outer deadline that cancels the
  whole request would close this gap.
- If uploads take too long, don't make clients wait for them: accept the SBOM
  and immediately return a token, which clients can use to poll the upload
  status, like DependencyTrack's own BOM upload API does. This is about the API
  contract with clients, independent of whether PIA does async I/O internally.
- Protect against replayed tokens (PyPI uses "jti" claim to track used tokens)
- Consider product-level authentication

## 11. References

- [Trusted Publishing (PyPI)](https://docs.pypi.org/trusted-publishers/)
- [GitHub OIDC Documentation](https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect)
- [GitLab ID Token Documentation](https://docs.gitlab.com/ci/secrets/id_token_authentication/)
- [Jenkins OIDC Provider Plugin](https://plugins.jenkins.io/oidc-provider/)
- [PyJWT Documentation](https://pyjwt.readthedocs.io/)
- [RFC6750 - OAuth 2.0 Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [End-to-end Proof of Concept](https://gitlab.eclipse.org/lukpueh/oidc-upload-demo)
- [Concept Document (restricted access)](https://docs.google.com/document/d/1DuvC7vRsbJQpY9q4selLuAuAO4AUXiyEmHrK-xQ6GW0/edit?tab=t.0#heading=h.k5o4i1fbhpd2)


## Appendix A: Token Examples

### GitHub Actions Token

```json
{
  "jti": "...",
  "sub": "repo:octo-org/octo-repo:ref:refs/heads/main",
  "aud": "pia.eclipse.org",
  "ref": "refs/heads/main",
  "sha": "...",
  "repository": "octo-org/octo-repo",
  "repository_owner": "octo-org",
  "run_id": "...",
  "run_number": "...",
  "run_attempt": "...",
  "actor": "octocat",
  "workflow": "CI",
  "head_ref": "",
  "base_ref": "",
  "event_name": "push",
  "ref_type": "branch",
  "job_workflow_ref": "octo-org/octo-repo/.github/workflows/ci.yml@refs/heads/main",
  "iss": "https://token.actions.githubusercontent.com",
  "nbf": 1632492000,
  "exp": 1632492900,
  "iat": 1632492000
}
```

### Eclipse GitLab Token

```json
{
  "project_id": "16770",
  "project_path": "eclipsefdn/security/gitlab-id-demo",
  "namespace_id": "1748",
  "namespace_path": "eclipsefdn/security",
  "user_id": "...",
  "user_login": "...",
  "user_email": "...",
  "user_access_level": "developer",
  "job_project_id": "16770",
  "job_project_path": "eclipsefdn/security/gitlab-id-demo",
  "job_namespace_id": "1748",
  "job_namespace_path": "eclipsefdn/security",
  "source_project_id": "16770",
  "source_project_path": "eclipsefdn/security/gitlab-id-demo",
  "source_namespace_id": "1748",
  "source_namespace_path": "eclipsefdn/security",
  "pipeline_id": "175652",
  "pipeline_source": "push",
  "job_id": "2339517",
  "ref": "main",
  "ref_type": "branch",
  "ref_path": "refs/heads/main",
  "ref_protected": "true",
  "job_source": "push",
  "runner_id": 2982,
  "runner_environment": "self-hosted",
  "sha": "2184a8f0ad3782ea857b61f415e42cb9f9680701",
  "project_visibility": "public",
  "ci_config_ref_uri": "gitlab.eclipse.org/eclipsefdn/security/gitlab-id-demo//.gitlab-ci.yml@refs/heads/main",
  "ci_config_sha": "2184a8f0ad3782ea857b61f415e42cb9f9680701",
  "jti": "76059480-782f-42c1-a9e3-d29d8383a0a3",
  "iat": 1793970050,
  "nbf": 1793970045,
  "exp": 1793973650,
  "iss": "https://gitlab.eclipse.org",
  "sub": "project_path:eclipsefdn/security/gitlab-id-demo:ref_type:branch:ref:main",
  "aud": "pia.eclipse.org"
}
```

### Jenkins Token

```json
{
    "aud": "pia.eclipse.org",
    "build_number": 2,
    "exp": 1765461015,
    "iat": 1765457415,
    "iss": "https://ci.eclipse.org/my-project/oidc",
    "sub": "https://ci.eclipse.org/my-project/job/oidc-upload-demo/"
}
```
