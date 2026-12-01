# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
* Grafana dashboard in `contrib/grafana/`, checked against the metric
  definitions by a test, and provisioned by the local `docker compose` stack
  together with Prometheus and Loki
* Grafana alert rule for unhandled upload errors in `contrib/grafana/alerts/`,
  covered by the same test

## [0.10.0] - 2026-11-13

### Added
* Eclipse GitLab workloads (#127)
* Threat model by `alpha-omega-security/threat-model`(#121)

### Changed
* Harden input sanitization for payload and token claims (#125)

### Fixed
* 500 on input corner cases (#125)
* Misc CI and dependency updates

> [!NOTE]
> The `v0.10.0` tag was accidentally pushed to an unmerged branch and includes
> two work-in-progress commits that add end-to-end tests (8053878, e7a60e3).
> They only touch `e2e/`, docs and dev tooling, and do not change the
> released Docker image.

## [0.9.0] - 2026-10-20

### Added
* Per-request ID in log lines and `X-Request-ID` response header (#106)

### Changed
* Log decisions and outcomes instead of steps, demote per-step lines to
  DEBUG (#106)

### Fixed
* 500 on upload validation errors with a non-UTF-8 body, and request body
  echoed back in validation error responses (#110)
* Reject non-string issuer in issuer lookup (#109)
* Misc CI and dependency updates (#98, #101, #103, #104, #105)
* Escape caller-supplied values in log messages (#106)
* Run blocking auth and upload I/O off the event loop, so that a slow or
  unreachable OIDC issuer no longer stalls all other requests (#112)
* Cap size and total read time of OIDC discovery and JWKS responses (#112)
* Restrict `jwks_uri` to paths under the issuer URL, and don't follow
  redirects in OIDC discovery and JWKS fetches (#113)

## [0.8.0] - 2026-09-28

### Added
* Prometheus metrics endpoint at `/metrics`

## [0.7.0] - 2026-09-25

### Added
* `release` and `schedule` GitHub events in allowlist (#99)

### Fixed
* Missing timeout on the DependencyTrack upload request (#97)
* Misc docs and CI (#90, #89, #94)

## [0.6.0] - 2026-07-29

### Added
* `sync` and `create-dt-projects` CLI (#68, #76, #82)
* Local CLI e2e test setup (#72, #77)

### Removed
* `add-workload` and `add-dt-project` CLI (#69)

### Fixed
* DB connection loss (#65)
* DB uniqueness constraints - DependencyTrack product names must be unique
  within EF projects (#73, #80)
* Block PRs on zizmor findings (#83)
* Match Jenkins issuer against registered workloads (#84)

## [0.5.0] - 2026-07-03

### Changed
* Uncouple db migration from app deployment (#61)

## [0.4.0] - 2026-07-01

### Fixed
* Validate issuer/URL by scheme and host instead of string prefix (#62)

## [0.3.0] - 2026-06-29

### Added
* Database CLI (#45)

### Changed
* Re-design model and replace projects.yaml with postgres database (#40, #58)
* Add verbose logging (#32)
* Separate authentication and API endpoint logic (#41)
* Strengthen GitHub authentication (#51)
* Change `/upload/sbom` response (#47)
* Misc CI improvements (#48, #50)

### Fixed
* Use correct DependendencyTrack HTTP request method (#30)
* Escape unverified JWT `iss` claim in log output (#60)

## [0.2.1] - 2026-03-10
* Include /livez endpoint

## [0.2.0] - 2026-03-05

### Added
* Support `isLatest` DependencyTrack post parameter

### Fixed
* Changed application port in Dockerfile

## [0.1.0] - 2026-01-21

### Added

- Initial release of PIA (Project Identity Authority)
- OIDC-based authentication broker for SBOM uploads to DependencyTrack
- FastAPI-based REST API
- Support for GitHub Actions OIDC tokens
- Support for Jenkins OIDC tokens
- Project configuration via `projects.yaml`
