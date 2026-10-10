#!/usr/bin/env python3
"""Build the "NIDS alarms" dashboard in OpenSearch Dashboards.

NOT part of the NIDS V1.9 product (see NOT_PRODUCT.md) — lab tooling only.

What it does, every run (idempotent: fixed saved-object ids, overwrite=true):
  1. refreshes the field lists of the nids-* index patterns, so new fields
     (e.g. explanation.* from `nids.cli live --explain`) become filterable;
  2. (re)creates every visualization, the latest-incidents saved search and
     the dashboard itself;
  3. sets two Dashboards advanced settings: dark theme, and
     ignoreFilterIfFieldNotInIndex (the filter bar uses nids-decisions
     field names; incident/correlation panels must not blank out).

Usage:  python3 build_dashboard.py   (needs Dashboards up on :5601)
Re-run it after the first explained incident closes, so nids-incidents
learns its explanation.* fields.

Design: panels follow the triage order — what is alarming, why it alarmed,
who is involved, is the sensor healthy. Colour is semantic and identical on
every panel: attack = oxide red (the only loud colour), uncertain = amber,
normal = slate; GMM detectors share one blue ramp, LOF teal, multimodz plum;
operational series are neutral grey.
"""
import json
import urllib.error
import urllib.parse
import urllib.request

OSD = "http://127.0.0.1:5601"
H = {"osd-xsrf": "true", "Content-Type": "application/json"}

PATTERNS = {
    "nids-incidents": "f4f89a40-b62e-11f1-8400-3fde7a0da23a",
    "nids-correlation": "0db7d000-bbde-11f1-acbf-8b62145bd1e5",
    "nids-engine": "d27cc750-bbdf-11f1-acbf-8b62145bd1e5",
    "nids-decisions": "e36bccf0-bbdf-11f1-acbf-8b62145bd1e5",
}
DEC = PATTERNS["nids-decisions"]
INC = PATTERNS["nids-incidents"]
COR = PATTERNS["nids-correlation"]
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"

# semantic palette --------------------------------------------------------------
ATTACK_RED = "#C2412D"
AMBER = "#D69A2D"
SLATE = "#5B7C8D"
GREEN = "#4E8F6A"
GREY = ["#8C959B", "#6B747A", "#B3BABF"]
COLORS = {
    # routes / verdicts
    "confident_attack": ATTACK_RED, "attack": ATTACK_RED,
    "uncertain": AMBER, "confident_normal": SLATE, "normal": SLATE,
    # detectors: GMM family on one blue ramp, LOF teal, multimodz plum
    "lof": "#2E7D7A", "gmm_5": "#2F5F8A", "gmm_10": "#5785AD", "gmm_50": "#8DB0CC",
    "multimodz": "#8A5A9E",
    # operations
    "sweep": GREY[0], "gc": GREY[1], "flush": GREY[2],
    "50th percentile of Latency": GREY[0], "95th percentile of Latency": AMBER,
    # correlation rules
    "long_persistent": AMBER, "burst_repeat": "#D9735E",
    # single-series bars
    "Attack decisions": ATTACK_RED, "Decisions": "#8A5A9E",
}


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(OSD + path, data=data, method=method, headers=H)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


# 0. index mappings ------------------------------------------------------------
# Incident explanations carry multimodz_top / ood_top as [["feature", count], ...].
# OpenSearch cannot index mixed string/number arrays (every such incident is
# rejected with "cannot be changed from type [long] to [text]"), so those two
# fields are stored in _source but not indexed. explanation.summary stays
# searchable. Adding a mapping for a field the index has never seen is allowed.
def es_put(path, body):
    req = urllib.request.Request("http://127.0.0.1:9200" + path, data=json.dumps(body).encode(),
                                 method="PUT", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


es_put("/nids-incidents/_mapping", {"properties": {"explanation": {"properties": {
    "multimodz_top": {"type": "object", "enabled": False},
    "ood_top": {"type": "object", "enabled": False}}}}})
print("nids-incidents: explanation pair lists stored, not indexed")


# 1. refresh field lists -------------------------------------------------------
meta = "&".join(f"meta_fields={m}" for m in ["_source", "_id", "_type", "_index", "_score"])
# create-or-replace with fixed ids, so a wiped .kibana index is rebuilt too;
for title, pid in PATTERNS.items():
    try:
        fields = call("GET", f"/api/index_patterns/_fields_for_wildcard?pattern={urllib.parse.quote(title)}&{meta}")["fields"]
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        fields = []
    if not any(f["name"] == "@timestamp" for f in fields):
        # index missing or still empty: a pattern without @timestamp breaks
        # every panel and Discover view on it — drop it, recreate on a later run
        try:
            call("DELETE", f"/api/saved_objects/index-pattern/{pid}")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
        print(f"skipped {title}: no data yet (run again once it has documents)")
        continue
    call("POST", f"/api/saved_objects/index-pattern/{pid}?overwrite=true",
         {"attributes": {"title": title, "timeFieldName": "@timestamp", "fields": json.dumps(fields)}})
    n_exp = sum(f["name"].startswith("explanation") for f in fields)
    print(f"refreshed {title}: {len(fields)} fields, {n_exp} explanation.*")


# 2. visualization helpers -----------------------------------------------------
def vis(vid, title, index_id, vtype, aggs, query="", params=None, refs=None, desc=""):
    state = {"title": title, "type": vtype, "aggs": aggs, "params": params or {}}
    search = {"query": {"query": query, "language": "kuery"}, "filter": []}
    references = list(refs or [])
    if index_id:
        search["indexRefName"] = INDEX_REF
        references.append({"name": INDEX_REF, "type": "index-pattern", "id": index_id})
    call("POST", f"/api/saved_objects/visualization/{vid}?overwrite=true", {
        "attributes": {"title": title, "visState": json.dumps(state),
                       "uiStateJSON": json.dumps({"vis": {"colors": COLORS}}),
                       "description": desc, "version": 1,
                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search)}},
        "references": references})
    return vid


def count(i="1", label=None):
    p = {"customLabel": label} if label else {}
    return {"id": i, "enabled": True, "type": "count", "schema": "metric", "params": p}


def metric(i, agg, field, label, **extra):
    return {"id": i, "enabled": True, "type": agg, "schema": "metric",
            "params": {"field": field, "customLabel": label, **extra}}


def terms(i, field, size, schema="bucket", label=None, order_by="1"):
    p = {"field": field, "size": size, "order": "desc", "orderBy": order_by,
         "otherBucket": False, "missingBucket": False}
    if label:
        p["customLabel"] = label
    return {"id": i, "enabled": True, "type": "terms", "schema": schema, "params": p}


def date_hist(i="2", schema="segment"):
    return {"id": i, "enabled": True, "type": "date_histogram", "schema": schema,
            "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 1,
                       "extended_bounds": {}, "customLabel": "Time indexed"}}


ATTACK = 'verdict.keyword : "attack"'
EXPLAINED = "explanation.method : *"
TABLE = {"perPage": 8, "showPartialRows": False, "showMetricsAtAllLevels": False,
         "showTotal": False, "totalFunc": "sum", "percentageCol": ""}


def kpi(ranges=None, scheme="Green to Red", size=34):
    """Metric tile. With ranges the number itself takes the range colour."""
    return {"addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {"percentageMode": False, "useRanges": False, "colorSchema": scheme,
                       "metricColorMode": "Labels" if ranges else "None",
                       "colorsRange": ranges or [{"from": 0, "to": 10**9}],
                       "labels": {"show": True}, "invertColors": False,
                       "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                 "subText": "", "fontSize": size}}}


def xy(chart="histogram", horizontal=False, mode="stacked", y_title="", x_title="",
       legend=True, legend_pos="bottom"):
    return {"type": chart, "addTooltip": True, "addLegend": legend, "legendPosition": legend_pos,
            "times": [], "addTimeMarker": False,
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category",
                              "position": "left" if horizontal else "bottom", "show": True,
                              "labels": {"show": True, "truncate": 200, "filter": True},
                              "title": {"text": x_title}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                           "position": "bottom" if horizontal else "left", "show": True,
                           "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": True},
                           "title": {"text": y_title}}],
            "seriesParams": [{"show": True, "type": chart, "mode": mode,
                              "data": {"label": y_title, "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "showCircles": False,
                              "interpolate": "linear", "lineWidth": 2}],
            "grid": {"categoryLines": False, "valueAxis": "ValueAxis-1"}}


def donut(legend_pos="right"):
    return {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": legend_pos,
            "isDonut": True,
            "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}}


def section(vid, heading, guidance):
    md = f"#### {heading}\n{guidance}"
    vis(vid, heading, None, "markdown", [], "",
        {"markdown": md, "fontSize": 12, "openLinksInNewTab": False})


# 3. panels --------------------------------------------------------------------
INTRO = """### NIDS alarms

Live output of the V1.9 detector on this machine. Work top to bottom: **what is alarming**, **why it alarmed**, **who is involved**, then check the sensor is healthy.

Times are when a record reached OpenSearch; the flow's own time is the `ts` field. Explanations describe how the frozen model's score responds to a flow's features — they are evidence, not proof of cause. The D37/D38 gates run in shadow mode and their log is not shipped here.
"""
vis("nids-v-header", "About this dashboard", None, "markdown", [], "",
    {"markdown": INTRO, "fontSize": 12, "openLinksInNewTab": False})

CONTROL_FIELDS = [("attrs.dst_ip.keyword", "Destination"),
                  ("attrs.dst_port.keyword", "Port"),
                  ("attrs.src_ip.keyword", "Source host"),
                  ("route.keyword", "Route")]
controls, control_refs = [], []
for n, (field, label) in enumerate(CONTROL_FIELDS):
    ref = f"control_{n}_index_pattern"
    controls.append({"id": str(n + 1), "fieldName": field, "label": label, "type": "list",
                     "parent": "", "indexPatternRefName": ref,
                     "options": {"type": "terms", "multiselect": True, "dynamicOptions": True,
                                 "size": 15, "order": "desc"}})
    control_refs.append({"name": ref, "type": "index-pattern", "id": DEC})
vis("nids-v-controls", "Narrow to", None, "input_control_vis", [], "",
    {"controls": controls, "updateFiltersOnChange": True, "useTimeFilter": True,
     "pinFilters": False}, refs=control_refs)

# KPI strip: attack count is the one loud number; the rest are quiet unless off-normal
ANY_IS_RED = [{"from": 0, "to": 1}, {"from": 1, "to": 10**9}]
vis("nids-v-alarms", "Attack decisions", DEC, "metric", [count(label="attack decisions")],
    ATTACK, kpi(ANY_IS_RED, size=44))
vis("nids-v-incidents", "Incidents", INC, "metric", [count(label="incidents opened")], "",
    kpi())
vis("nids-v-explained", "Explained", DEC, "metric", [count(label="decisions with an explanation")],
    EXPLAINED, kpi())
vis("nids-v-corr-count", "Correlation tags", COR, "metric",
    [count(label="multi-stage tags")], "", kpi())
vis("nids-v-latency-kpi", "Scoring latency", DEC, "metric",
    [metric("1", "percentiles", "scoring_latency_ms", "ms", percents=[95])], "",
    kpi([{"from": 0, "to": 20}, {"from": 20, "to": 50}, {"from": 50, "to": 10**9}]))
vis("nids-v-degraded", "Degraded decisions", DEC, "metric",
    [count(label="scored without a full model")], "degraded : true",
    kpi([{"from": 0, "to": 1}, {"from": 1, "to": 10}, {"from": 10, "to": 10**9}]))

# What is alarming
section("nids-v-sec-what", "What is alarming",
        "Attack decisions over time, and the destinations producing them. "
        "Use **Narrow to** above to follow one service through every panel.")
vis("nids-v-timeline", "Attack decisions by route", DEC, "histogram",
    [count(label="Attack decisions"), date_hist(), terms("3", "route.keyword", 5, "group")],
    ATTACK, xy(y_title="Attack decisions", legend_pos="top"))
vis("nids-v-heatmap", "When each destination alarmed", DEC, "heatmap",
    [count(label="Attack decisions"), date_hist("2", "segment"),
     terms("3", "attrs.dst_ip.keyword", 12, "group", label="Destination")],
    ATTACK, {"type": "heatmap", "addTooltip": True, "addLegend": True, "enableHover": True,
             "legendPosition": "right", "times": [], "colorsNumber": 5, "colorSchema": "Yellow to Red",
             "setColorRange": False, "colorsRange": [], "invertColors": False,
             "percentageMode": False,
             "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                            "scale": {"type": "linear", "defaultYExtents": False},
                            "labels": {"show": False, "rotate": 0, "overwriteColor": False,
                                       "color": "black"}}]})
vis("nids-v-services", "Top alarming services", DEC, "table",
    [count(label="Alarms"), terms("2", "attrs.dst_ip.keyword", 15, label="Destination"),
     terms("3", "attrs.dst_port.keyword", 3, label="Port"),
     metric("4", "max", "fused", "Highest fused score")], ATTACK, TABLE)

# Why it alarmed
section("nids-v-sec-why", "Why it alarmed",
        "From the live `--explain` blocks. Summaries repeat across flows of one pattern; "
        "a feature that is *normally constant* in its cluster usually points at a model-data "
        "quirk, not new traffic. For family-level attribution run `nids.cli explain`.")
vis("nids-v-summaries", "Most common explanations", DEC, "table",
    [count(label="Decisions"), terms("2", "explanation.summary.keyword", 20, label="Explanation")],
    "explanation.summary : *", TABLE)
vis("nids-v-mmz", "Features multimodz flagged", DEC, "histogram",
    [count(label="Decisions"),
     terms("2", "explanation.multimodz.top.feature.keyword", 10, "segment", label="Feature")],
    "explanation.multimodz.alarm : true",
    xy(horizontal=True, legend=False, y_title="Decisions with the feature in its top 3"))
vis("nids-v-drivers", "Detector percentiles", DEC, "histogram",
    [metric(str(i + 1), "avg", f"explanation.drivers.{d}", d)
     for i, d in enumerate(["lof", "gmm_5", "gmm_10", "gmm_50", "multimodz"])],
    EXPLAINED, xy(mode="normal", y_title="Mean percentile on explained decisions",
                  legend_pos="right"))
vis("nids-v-terms", "What makes up the fused score", DEC, "histogram",
    [metric(str(i + 1), "avg", f"explanation.fused_terms.{d}", d)
     for i, d in enumerate(["lof", "gmm_5", "gmm_10", "gmm_50"])],
    EXPLAINED, xy(mode="normal", y_title="Mean weighted term", legend_pos="right"))
vis("nids-v-fused-hist", "Fused score of attack decisions", DEC, "histogram",
    [count(label="Attack decisions"),
     {"id": "2", "enabled": True, "type": "histogram", "schema": "segment",
      "params": {"field": "fused", "interval": 0.05, "min_doc_count": False,
                 "has_extended_bounds": False, "extended_bounds": {},
                 "customLabel": "Fused score"}}],
    ATTACK, xy(legend=False, y_title="Attack decisions", x_title="Fused score"))

# Who is involved
section("nids-v-sec-who", "Who is involved",
        "Hosts on this network that raised alarms, the incidents they were grouped into, "
        "and any multi-stage patterns the correlator tagged.")
vis("nids-v-sources", "Source hosts", DEC, "table",
    [count(label="Alarms"), terms("2", "attrs.src_ip.keyword", 15, label="Source host"),
     {"id": "3", "enabled": True, "type": "cardinality", "schema": "metric",
      "params": {"field": "attrs.dst_ip.keyword", "customLabel": "Destinations"}}],
    ATTACK, TABLE)
vis("nids-v-inc-services", "Incidents by destination", INC, "table",
    [count(label="Incidents"), terms("2", "dst_ip.keyword", 15, label="Destination"),
     terms("3", "signature.keyword", 3, label="Signature"),
     metric("4", "sum", "n_decisions", "Decisions"), metric("5", "max", "score.max", "Top score")],
    "", TABLE)
vis("nids-v-corr-rules", "Correlation rules", COR, "pie",
    [count(label="Tags"), terms("2", "rule.keyword", 10, "segment", label="Rule")], "",
    donut("bottom"))

# Is the sensor healthy
section("nids-v-sec-health", "Is the sensor healthy",
        "Scoring should stay well under 50 ms at the 95th percentile, and nearly all "
        "decisions should land on a confident route. A gap in volume means capture stopped.")
vis("nids-v-latency", "Scoring latency", DEC, "line",
    [metric("1", "percentiles", "scoring_latency_ms", "Latency", percents=[50, 95]), date_hist()],
    "", xy("line", mode="normal", y_title="ms", legend_pos="top"))
vis("nids-v-volume", "Decisions scored", DEC, "area",
    [count(label="Decisions"), date_hist(), terms("3", "emitter.keyword", 5, "group",
                                                  label="Emitter")],
    "", xy("area", mode="stacked", y_title="Decisions", legend_pos="top"))
vis("nids-v-routes", "All decisions by route", DEC, "pie",
    [count(label="Decisions"), terms("2", "route.keyword", 5, "segment", label="Route")], "",
    donut("bottom"))

# latest incidents (saved search)
call("POST", "/api/saved_objects/search/nids-s-incidents?overwrite=true", {
    "attributes": {
        "title": "Latest incidents",
        "columns": ["incident_id", "src_ip", "dst_ip", "signature", "n_decisions",
                    "score.max", "close_reason", "explanation.summary"],
        "sort": [["@timestamp", "desc"]], "description": "", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "query": {"query": "", "language": "kuery"}, "filter": [],
            "indexRefName": INDEX_REF})}},
    "references": [{"name": INDEX_REF, "type": "index-pattern", "id": INC}]})

# 4. dashboard -----------------------------------------------------------------
V, S = "visualization", "search"
# (id, type, x, y, w, h, show_title) — 48-column grid
layout = [
    ("nids-v-header", V, 0, 0, 30, 9, False), ("nids-v-controls", V, 30, 0, 18, 9, True),
    ("nids-v-alarms", V, 0, 9, 12, 7, True), ("nids-v-incidents", V, 12, 9, 7, 7, True),
    ("nids-v-explained", V, 19, 9, 7, 7, True), ("nids-v-corr-count", V, 26, 9, 7, 7, True),
    ("nids-v-latency-kpi", V, 33, 9, 8, 7, True), ("nids-v-degraded", V, 41, 9, 7, 7, True),

    ("nids-v-sec-what", V, 0, 16, 48, 3, False),
    ("nids-v-timeline", V, 0, 19, 30, 13, True), ("nids-v-services", V, 30, 19, 18, 13, True),
    ("nids-v-heatmap", V, 0, 32, 48, 14, True),

    ("nids-v-sec-why", V, 0, 46, 48, 4, False),
    ("nids-v-summaries", V, 0, 50, 28, 14, True), ("nids-v-mmz", V, 28, 50, 20, 14, True),
    ("nids-v-drivers", V, 0, 64, 16, 12, True), ("nids-v-terms", V, 16, 64, 16, 12, True),
    ("nids-v-fused-hist", V, 32, 64, 16, 12, True),

    ("nids-v-sec-who", V, 0, 76, 48, 3, False),
    ("nids-v-sources", V, 0, 79, 16, 14, True), ("nids-v-inc-services", V, 16, 79, 20, 14, True),
    ("nids-v-corr-rules", V, 36, 79, 12, 14, True),
    ("nids-s-incidents", S, 0, 93, 48, 12, True),

    ("nids-v-sec-health", V, 0, 105, 48, 3, False),
    ("nids-v-latency", V, 0, 108, 18, 12, True), ("nids-v-volume", V, 18, 108, 18, 12, True),
    ("nids-v-routes", V, 36, 108, 12, 12, True),
]
panels, refs = [], []
for n, (oid, otype, x, y, w, h, show_title) in enumerate(layout):
    pid = str(n + 1)
    cfg = {} if show_title else {"hidePanelTitles": True}
    panels.append({"version": "2.0.0", "panelIndex": pid, "embeddableConfig": cfg,
                   "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
                   "panelRefName": f"panel_{n}"})
    refs.append({"name": f"panel_{n}", "type": otype, "id": oid})

call("POST", "/api/saved_objects/dashboard/nids-alarms?overwrite=true", {
    "attributes": {
        "title": "NIDS alarms",
        "description": "Live NIDS alarms, incidents and --explain explanations (lab OpenSearch).",
        "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 60000},
        "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})}},
    "references": refs})

# 5. advanced settings ---------------------------------------------------------
call("POST", "/api/opensearch-dashboards/settings",
     {"changes": {"courier:ignoreFilterIfFieldNotInIndex": True, "theme:darkMode": True}})
print(f"{len(layout)} panels -> {OSD}/app/dashboards#/view/nids-alarms")
