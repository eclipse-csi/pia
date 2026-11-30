# Grafana dashboard

`pia-overview.json` is the source of truth for the PIA Grafana dashboard. It is
the classic dashboard JSON model, which every Grafana version imports and every
provisioning mechanism (file provider, Helm sidecar ConfigMap) consumes. It
selects the Prometheus datasource through a dashboard variable, so it needs no
per-instance edits.

`tests/test_dashboard.py` checks every metric and label the dashboard queries
against the definitions in `pia/metrics.py`, so a renamed metric fails CI
instead of leaving an empty panel.

## Deploying it

Dashboards → New → Import, paste the file, pick the Prometheus datasource. The
dashboard `uid` is `pia-overview`, so re-importing overwrites the existing
dashboard rather than creating a copy.

## Changing it

Either edit the JSON here and re-import, or edit in the Grafana UI and export
it back: Export → Export as JSON, choosing the classic model (not the v2
resource on Grafana 12+), then remove the instance-specific `id` and `version`
fields and commit. Do not leave a UI change unexported: there is no automatic
sync, so the live dashboard and this file only agree when someone makes them.

## Trying it locally

The `docker compose` stack provisions Prometheus and Grafana with this
dashboard; see "Local Testing" in the top-level README. Provisioned dashboards
cannot be saved from the UI, so export changes as described above.
