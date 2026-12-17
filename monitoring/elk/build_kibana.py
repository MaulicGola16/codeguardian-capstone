"""Generate the Kibana saved objects for the ELK stack.

    python monitoring/elk/build_kibana.py

Writes monitoring/elk/setup/kibana-objects.ndjson, imported by the elk-setup container:
the data view ``codeguardian-logs-*`` (app.trace_id rendered as a link to the trace in
Grafana/Tempo), three saved searches and the "CodeGuardian logs (ELK)" dashboard.
``__GRAFANA_URL__`` is replaced at import time with GRAFANA_PUBLIC_URL.
"""

# ruff: noqa: E501
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

OUT = Path(__file__).parent / "setup" / "kibana-objects.ndjson"
DV = "codeguardian-logs"
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def trace_url_template() -> str:
    pane = {
        "a": {
            "datasource": "tempo",
            "queries": [
                {
                    "refId": "A",
                    "datasource": {"type": "tempo", "uid": "tempo"},
                    "queryType": "traceql",
                    "query": "XTRACEIDX",
                }
            ],
            "range": {"from": "now-7d", "to": "now"},
        }
    }
    encoded = quote(json.dumps(pane, separators=(",", ":")), safe="")
    return "__GRAFANA_URL__/explore?schemaVersion=1&panes=" + encoded.replace(
        "XTRACEIDX", "{{value}}"
    )


def search_source(query: str = "", with_index: bool = True) -> str:
    src = {"query": {"query": query, "language": "kuery"}, "filter": []}
    if with_index:
        src["indexRefName"] = INDEX_REF
    return json.dumps(src)


def index_ref() -> list[dict]:
    return [{"name": INDEX_REF, "type": "index-pattern", "id": DV}]


def data_view() -> dict:
    formats = {
        "app.trace_id": {
            "id": "url",
            "params": {
                "urlTemplate": trace_url_template(),
                "labelTemplate": "{{value}} (open trace)",
            },
        }
    }
    return {
        "id": DV,
        "type": "index-pattern",
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.0.0",
        "attributes": {
            "title": "codeguardian-logs-*",
            "name": "CodeGuardian logs",
            "timeFieldName": "@timestamp",
            "fieldFormatMap": json.dumps(formats),
        },
        "references": [],
    }


COLUMNS = ["app.service", "app.level", "app.event", "app.scan_id", "app.error_code", "app.trace_id"]


def search(sid: str, title: str, query: str, columns=COLUMNS) -> dict:
    return {
        "id": sid,
        "type": "search",
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.0.0",
        "attributes": {
            "title": title,
            "description": "",
            "columns": list(columns),
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)},
        },
        "references": index_ref(),
    }


def vis(
    vid: str, title: str, vis_type: str, aggs: list[dict], params: dict, query: str = ""
) -> dict:
    state = {"title": title, "type": vis_type, "aggs": aggs, "params": params}
    return {
        "id": vid,
        "type": "visualization",
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.5.0",
        "attributes": {
            "title": title,
            "description": "",
            "version": 1,
            "uiStateJSON": "{}",
            "visState": json.dumps(state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)},
        },
        "references": index_ref(),
    }


def count(aid="1"):
    return {"id": aid, "enabled": True, "type": "count", "params": {}, "schema": "metric"}


def terms(aid, field, schema, size=10):
    return {
        "id": aid,
        "enabled": True,
        "type": "terms",
        "schema": schema,
        "params": {
            "field": field,
            "size": size,
            "order": "desc",
            "orderBy": "1",
            "otherBucket": False,
            "missingBucket": False,
        },
    }


def metric_params():
    return {
        "addTooltip": True,
        "addLegend": False,
        "type": "metric",
        "metric": {
            "percentageMode": False,
            "useRanges": False,
            "colorSchema": "Green to Red",
            "metricColorMode": "None",
            "colorsRange": [{"from": 0, "to": 10000}],
            "labels": {"show": True},
            "invertColors": False,
            "style": {
                "bgFill": "#000",
                "bgColor": False,
                "labelColor": False,
                "subText": "",
                "fontSize": 48,
            },
        },
    }


TABLE = {
    "perPage": 10,
    "showPartialRows": False,
    "showMetricsAtAllLevels": False,
    "showTotal": False,
    "totalFunc": "sum",
    "percentageCol": "",
}
PIE = {
    "type": "pie",
    "addTooltip": True,
    "legendDisplay": "show",
    "legendPosition": "right",
    "isDonut": True,
    "labels": {"show": False, "values": True, "last_level": True, "truncate": 100},
    "palette": {"type": "palette", "name": "kibana_palette"},
    "distinctColors": True,
}
HISTOGRAM = {
    "type": "histogram",
    "grid": {"categoryLines": False},
    "categoryAxes": [
        {
            "id": "CategoryAxis-1",
            "type": "category",
            "position": "bottom",
            "show": True,
            "scale": {"type": "linear"},
            "labels": {"show": True, "filter": True, "truncate": 100},
            "title": {},
        }
    ],
    "valueAxes": [
        {
            "id": "ValueAxis-1",
            "name": "LeftAxis-1",
            "type": "value",
            "position": "left",
            "show": True,
            "scale": {"type": "linear", "mode": "normal"},
            "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
            "title": {"text": "Log lines"},
        }
    ],
    "seriesParams": [
        {
            "show": True,
            "type": "histogram",
            "mode": "stacked",
            "data": {"label": "Log lines", "id": "1"},
            "valueAxis": "ValueAxis-1",
            "drawLinesBetweenPoints": True,
            "lineWidth": 2,
            "showCircles": True,
        }
    ],
    "addTooltip": True,
    "legendPosition": "right",
    "times": [],
    "addTimeMarker": False,
    "labels": {"show": False},
    "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
    "detailedTooltip": True,
    "palette": {"type": "palette", "name": "kibana_palette"},
    "isVislibVis": True,
}
DATE_HIST = {
    "id": "2",
    "enabled": True,
    "type": "date_histogram",
    "schema": "segment",
    "params": {
        "field": "@timestamp",
        "useNormalizedEsInterval": True,
        "interval": "auto",
        "drop_partials": False,
        "min_doc_count": 1,
        "extended_bounds": {},
    },
}


def objects() -> list[dict]:
    vs = [
        vis("cg-elk-lines", "Log lines", "metric", [count()], metric_params()),
        vis(
            "cg-elk-errors-count",
            "ERROR log lines",
            "metric",
            [count()],
            metric_params(),
            query="app.level:ERROR",
        ),
        vis(
            "cg-elk-scans",
            "Scans seen in logs",
            "metric",
            [
                {
                    "id": "1",
                    "enabled": True,
                    "type": "cardinality",
                    "params": {"field": "app.scan_id"},
                    "schema": "metric",
                }
            ],
            metric_params(),
        ),
        vis(
            "cg-elk-security-count",
            "Security events",
            "metric",
            [count()],
            metric_params(),
            query="app.event_type:security",
        ),
        vis(
            "cg-elk-volume",
            "Log volume by service",
            "histogram",
            [count(), DATE_HIST, terms("3", "app.service", "group", 12)],
            HISTOGRAM,
        ),
        vis(
            "cg-elk-levels",
            "Log lines by level",
            "pie",
            [count(), terms("2", "app.level", "segment")],
            PIE,
        ),
        vis(
            "cg-elk-error-codes",
            "Errors by code and service",
            "table",
            [count(), terms("2", "app.error_code", "bucket"), terms("3", "app.service", "bucket")],
            TABLE,
            query="app.error_code:*",
        ),
        vis(
            "cg-elk-errors-by-service",
            "ERROR lines by service",
            "table",
            [count(), terms("2", "app.service", "bucket", 12)],
            TABLE,
            query="app.level:ERROR",
        ),
    ]
    ss = [
        search("cg-elk-all", "CodeGuardian: all logs", ""),
        search(
            "cg-elk-errors",
            "CodeGuardian: errors and warnings",
            "app.level:(ERROR or WARNING or CRITICAL)",
        ),
        search(
            "cg-elk-security",
            "CodeGuardian: security events (prompt injection)",
            "app.event_type:security",
            [
                "app.service",
                "app.security_event",
                "app.repo",
                "app.path",
                "app.scan_id",
                "app.trace_id",
            ],
        ),
    ]
    layout = [
        ("cg-elk-lines", "visualization", 0, 0, 12, 7),
        ("cg-elk-errors-count", "visualization", 12, 0, 12, 7),
        ("cg-elk-scans", "visualization", 24, 0, 12, 7),
        ("cg-elk-security-count", "visualization", 36, 0, 12, 7),
        ("cg-elk-volume", "visualization", 0, 7, 32, 14),
        ("cg-elk-levels", "visualization", 32, 7, 16, 14),
        ("cg-elk-error-codes", "visualization", 0, 21, 24, 13),
        ("cg-elk-errors-by-service", "visualization", 24, 21, 24, 13),
        ("cg-elk-errors", "search", 0, 34, 48, 16),
        ("cg-elk-security", "search", 0, 50, 48, 12),
    ]
    panels, refs = [], []
    for i, (oid, otype, x, y, w, h) in enumerate(layout, start=1):
        panels.append(
            {
                "version": "8.15.3",
                "type": otype,
                "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                "panelIndex": str(i),
                "embeddableConfig": {"enhancements": {}},
                "panelRefName": f"panel_{i}",
            }
        )
        refs.append({"name": f"panel_{i}", "type": otype, "id": oid})
    dashboard = {
        "id": "cg-elk-dashboard",
        "type": "dashboard",
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.9.0",
        "attributes": {
            "title": "CodeGuardian logs (ELK)",
            "description": "Logs of every CodeGuardian container (Filebeat → Logstash → Elasticsearch). Click a trace_id to open the trace in Grafana (Tempo).",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps(
                {
                    "useMargins": True,
                    "syncColors": False,
                    "syncCursor": True,
                    "syncTooltips": False,
                    "hidePanelTitles": False,
                }
            ),
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(with_index=False)},
        },
        "references": refs,
    }
    return [data_view(), *vs, *ss, dashboard]


def main() -> None:
    OUT.write_text("\n".join(json.dumps(o) for o in objects()) + "\n", encoding="utf-8")
    print(f"{OUT}: {len(objects())} objects")


if __name__ == "__main__":
    main()
