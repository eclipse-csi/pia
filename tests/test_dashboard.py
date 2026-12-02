"""Check the Grafana dashboard and alert rules against the metric definitions.

Every metric and label name they query must exist, so that a renamed metric
fails here instead of leaving an empty panel or a silent alert in production.
"""

import json
import re
from pathlib import Path
from typing import get_args

import pytest
import yaml
from prometheus_client import REGISTRY
from prometheus_client.metrics import MetricWrapperBase

from pia import metrics

GRAFANA = Path(__file__).parents[1] / "contrib" / "grafana"
DASHBOARD = GRAFANA / "pia-overview.json"
ALERT_RULES = GRAFANA / "alerts" / "pia-rules.yml"

# A metric name, optionally followed by its label matchers.
METRIC_REF = re.compile(r"\b((?:pia|process|python)_[a-z_]+|up)\b(?:\{([^}]*)\})?")
LABEL_KEY = re.compile(r"(\w+)\s*(?:=~|!~|!=|=)")

# Suffixes prometheus_client appends per metric type.
SUFFIXES = {
    "counter": ("_total", "_created"),
    "histogram": ("_bucket", "_count", "_sum", "_created"),
    "gauge": ("",),
    "info": ("_info",),
}

# Labels every series carries, added by Prometheus itself.
TARGET_LABELS = {"job", "instance"}


def _pia_metrics() -> dict[str, set[str]]:
    """Sample name -> allowed label names, for the metrics defined in pia."""
    out: dict[str, set[str]] = {}
    for obj in vars(metrics).values():
        if not isinstance(obj, MetricWrapperBase):
            continue
        [described] = obj.describe()
        labels = set(obj._labelnames) | TARGET_LABELS
        for suffix in SUFFIXES[described.type]:
            name = described.name + suffix
            out[name] = labels | ({"le"} if suffix == "_bucket" else set())
    # Info metrics carry their values as labels.
    out["pia_build_info"] |= {"version"}
    return out


def _default_collectors() -> dict[str, set[str]]:
    """Sample name -> label names, for prometheus_client's default collectors."""
    out: dict[str, set[str]] = {}
    # The process collector only exports on Linux, so process_* metrics are
    # allowed by prefix in the test instead.
    for metric in REGISTRY.collect():
        if metric.name.startswith("python_"):
            for sample in metric.samples:
                out.setdefault(sample.name, set(TARGET_LABELS)).update(sample.labels)
    return out


def _expressions() -> list[tuple[str, str]]:
    dashboard = json.loads(DASHBOARD.read_text())
    exprs = []
    for panel in dashboard["panels"]:
        for target in panel.get("targets", []):
            if target["datasource"]["type"] == "prometheus":
                exprs.append((panel["title"], target["expr"]))
    for var in dashboard["templating"]["list"]:
        if var["type"] == "query":
            exprs.append((f"variable {var['name']}", var["query"]["query"]))
    for group in yaml.safe_load(ALERT_RULES.read_text())["groups"]:
        for rule in group["rules"]:
            exprs.append((f"alert {rule['alert']}", rule["expr"]))
    return exprs


KNOWN = _pia_metrics() | _default_collectors() | {"up": set(TARGET_LABELS)}


@pytest.mark.parametrize(("where", "expr"), _expressions())
def test_queries_only_reference_defined_metrics_and_labels(where, expr):
    refs = METRIC_REF.findall(expr)
    assert refs, f"{where}: no metric reference found in {expr!r}"
    for name, matchers in refs:
        if name.startswith("process_"):
            allowed = TARGET_LABELS
        else:
            assert name in KNOWN, f"{where}: unknown metric {name}"
            allowed = KNOWN[name]
        for label in LABEL_KEY.findall(matchers):
            assert label in allowed, f"{where}: {name} has no label {label}"


# Exact-match label values for the labels whose values are fixed sets.
LABEL_VALUE = re.compile(r'\b(outcome|reason|status|path)="([^"]*)"')
ALLOWED_VALUES = {
    "outcome": set(get_args(metrics.UploadOutcome)),
    "reason": set(get_args(metrics.RejectionReason)),
}


@pytest.mark.parametrize(("where", "expr"), _expressions())
def test_label_values_are_valid(where, expr):
    for label, value in LABEL_VALUE.findall(expr):
        if label in ALLOWED_VALUES:
            assert value in ALLOWED_VALUES[label], f"{where}: {label}={value!r}"
        elif label == "status":
            assert value == metrics.DISCONNECTED_STATUS or value.isdigit(), (
                f"{where}: status={value!r}"
            )
        elif label == "path":
            assert value == metrics.UNMATCHED_PATH or value.startswith("/"), (
                f"{where}: path={value!r}"
            )


def test_dashboard_has_no_instance_specific_fields():
    dashboard = json.loads(DASHBOARD.read_text())
    assert dashboard["uid"] == "pia-overview"
    assert "id" not in dashboard and "version" not in dashboard
    datasources = [
        v for v in dashboard["templating"]["list"] if v["type"] == "datasource"
    ]
    assert {v["query"] for v in datasources} == {"prometheus", "loki"}
    assert all(v["current"] == {} for v in datasources)
