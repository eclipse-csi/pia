# Grafana dashboard

`pia-overview.json` is the source of truth for the PIA Grafana dashboard. It is
the classic dashboard JSON model, which every Grafana version imports and every
provisioning mechanism (file provider, Helm sidecar ConfigMap) consumes. It
selects the Prometheus datasource through a dashboard variable, so it needs no
per-instance edits.

The "Error log" panel in the "Upload errors" row reads the PIA pod logs from
Loki for the dashboard's time range, so an error counted above can be followed
to its log lines. It uses two variables: the Loki datasource, and the LogQL
stream selector for the PIA container, which defaults to `{container="pia"}`
and has to match how the log collector labels the pod. Set it once and save
the dashboard with the current variable values.

`alerts/pia-rules.yml` holds the alert rules, in the Prometheus rule-file
format because that is what Grafana's UI imports. `PiaUnhandledUploadErrors`
fires when the "Unhandled upload errors" panel would show anything above 0 in
the last 10 minutes.

`tests/test_dashboard.py` checks every metric and label the dashboard and the
alert rules query against the definitions in `pia/metrics.py`, so a renamed
metric fails CI instead of leaving an empty panel or a silent alert.

## Deploying the dashboard

Dashboards → New → Import, paste the file, pick the Prometheus datasource
(`prometheus-infra` in production). The
dashboard `uid` is `pia-overview`, so re-importing overwrites the existing
dashboard rather than creating a copy.

## Deploying the alert rules

1. Create and test an email contact point: Alerting → Contact points → Create.
2. Alerting → Alert rules → More → Import alert rules. Under "Import source"
   select "Prometheus YAML file" and upload `alerts/pia-rules.yml`. Under
   "Select data source" pick the same Prometheus datasource the dashboard
   uses (`prometheus-infra` in production). Choose a folder of its own, e.g.
   "PIA": the import can overwrite rules in a folder that already has some.
3. The Prometheus format cannot name a contact point. Open each imported
   rule → Edit, select the contact point under the notifications section, and
   save. Imported rules stay editable in the UI.

Re-importing creates new rules rather than updating the existing ones, so
delete the old PIA folder's rules first.

## Changing it

Either edit the JSON here and re-import, or edit in the Grafana UI and export
it back: Export → Export as JSON, choosing the classic model (not the v2
resource on Grafana 12+), then remove the instance-specific `id` and `version`
fields and commit. Do not leave a UI change unexported: there is no automatic
sync, so the live dashboard and this file only agree when someone makes them.

## Trying it locally

The `docker compose` stack provisions Prometheus, Loki and Grafana with this
dashboard; see "Local Testing" in the top-level README. Grafana Alloy
(`contrib/alloy/config.alloy`) ships the container logs to Loki labeled
`container="pia"`, which the default stream selector expects. Provisioned
dashboards cannot be saved from the UI, so export changes as described above.
