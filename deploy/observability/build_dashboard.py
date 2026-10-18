#!/usr/bin/env python3
"""Build the NIDS dashboard set in OpenSearch Dashboards.

NOT part of the NIDS V1.9 product (see NOT_PRODUCT.md) — lab tooling only.

What it does, every run (idempotent: fixed saved-object ids, overwrite=true):
  1. refreshes the field lists of the nids-* index patterns, so new fields
     (e.g. explanation.* from `nids.cli live --explain`) become filterable;
  2. (re)creates every visualization, saved search and the linked
     dashboards: Rules, D28 scores, Incidents & correlation, Gate review,
     Engine vs D28, Sensor & runs (+ Logs);
  3. sets two Dashboards advanced settings: dark theme, and
     ignoreFilterIfFieldNotInIndex (the filter bar uses nids-decisions
     field names; incident/correlation panels must not blank out).

Usage:  python3 build_dashboard.py   (needs Dashboards up on :5601)
        NIDS_OSD_URL / NIDS_OS_URL point it at another stack (tests).
Re-run it after the first explained incident closes, so nids-incidents
learns its explanation.* fields, after triage first writes data, and
after the first rule incident closes (the Rules board appears then).

Design rules, shared by every board:
  - one job per board; a tab strip on top names the boards, one sentence
    under it says what this board is for;
  - red means act now and is used for nothing else (attack decisions,
    incidents shown to the SOC, scans, ingest errors); review numbers and
    advisory numbers stay neutral; uncertain = amber, normal = slate;
    GMM detectors one blue ramp, LOF teal, multimodz plum, operations grey;
  - guidance lives in each panel's description (the (i) on its title),
    never in free-standing text panels;
  - number tiles share one size; panel titles are sentence-case statements
    of what is measured.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

OSD = os.environ.get("NIDS_OSD_URL", "http://127.0.0.1:5601")
OS = os.environ.get("NIDS_OS_URL", "http://127.0.0.1:9200")
H = {"osd-xsrf": "true", "Content-Type": "application/json"}

PATTERNS = {
    "nids-incidents": "f4f89a40-b62e-11f1-8400-3fde7a0da23a",
    "nids-correlation": "0db7d000-bbde-11f1-acbf-8b62145bd1e5",
    "nids-engine": "d27cc750-bbdf-11f1-acbf-8b62145bd1e5",
    "nids-decisions": "e36bccf0-bbdf-11f1-acbf-8b62145bd1e5",
    "nids-gate": "cc9640c3-6556-4f95-baac-3c7d3f2741af",
    "nids-loop-events": "16fb7a04-5c35-4de4-95cf-3324082928a1",
    "nids-triage": "3d2a5710-0d41-4a76-9070-12943cc77eb5",
    "nids-run-reports": "47e3d5e7-86b3-4707-9fa2-5b0015bc736c",
    "nids-engine-reports": "bb9e2c68-2f0f-4b4e-bc24-43efddb2dae6",
    "nids-app": "b49c9b4b-b703-4606-b628-23fc2453537a",
    "nids-rule-alerts": "5c1e0f7a-3d2b-4a8e-9f61-7b2d8c4e1a90",
}
DEC = PATTERNS["nids-decisions"]
INC = PATTERNS["nids-incidents"]
COR = PATTERNS["nids-correlation"]
ENG = PATTERNS["nids-engine"]
GATE = PATTERNS["nids-gate"]
LOOP = PATTERNS["nids-loop-events"]
TRI = PATTERNS["nids-triage"]
RUNREP = PATTERNS["nids-run-reports"]
ENGREP = PATTERNS["nids-engine-reports"]
APP = PATTERNS["nids-app"]
RAL = PATTERNS["nids-rule-alerts"]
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
    # incident visibility
    "Shown": ATTACK_RED, "Demoted": GREY[1],
    # gate rules: review items, never alarm-red
    "mm_floor": SLATE, "mcast": GREY[0],
    # rule engines (neutral), D28 advisory priority of a rule incident
    "suricata": "#2F5F8A", "zeek": "#2E7D7A",
    "high": ATTACK_RED, "medium": AMBER, "none": SLATE,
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
    req = urllib.request.Request(OS + path, data=json.dumps(body).encode(),
                                 method="PUT", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


# Rule records carry rule.id = the Suricata sid (a number) or the Zeek note
# (a string): dynamic mapping would type it from whichever came first and
# reject the other engine. Mapped keyword up front — by an index template
# (indices created later) and on the indices that already exist.
EXPLAIN_MAP = {"explanation": {"properties": {
    "multimodz_top": {"type": "object", "enabled": False},
    "ood_top": {"type": "object", "enabled": False}}}}
RULE_MAP = {"rule": {"properties": {"id": {"type": "keyword"}}},
            "d28_advisory": {"properties": {"max_fused": {"type": "float"}}}}
es_put("/_index_template/nids-rules", {
    "index_patterns": ["nids-incidents*", "nids-rule-alerts*"], "priority": 10,
    "template": {"mappings": {"properties": {**EXPLAIN_MAP, **RULE_MAP}}}})
for index, props in (("nids-incidents", {**EXPLAIN_MAP, **RULE_MAP}),
                     ("nids-rule-alerts", RULE_MAP)):
    try:
        es_put(f"/{index}/_mapping", {"properties": props})
    except urllib.error.HTTPError as e:
        if e.code != 404:     # index not created yet: the template covers it
            raise
print("mappings: explanation pair lists stored, not indexed; rule.id keyword")


# 1. refresh field lists -------------------------------------------------------
meta = "&".join(f"meta_fields={m}" for m in ["_source", "_id", "_type", "_index", "_score"])
AVAIL = set()   # patterns that have data; panels on a missing one are skipped
FIELDS = {}     # pattern title -> field names, for panels on optional fields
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
    AVAIL.add(title)
    FIELDS[title] = {f["name"] for f in fields}
    n_exp = sum(f["name"].startswith("explanation") for f in fields)
    print(f"refreshed {title}: {len(fields)} fields, {n_exp} explanation.*")


# 2. visualization helpers -----------------------------------------------------
TITLE_OF = {pid: t for t, pid in PATTERNS.items()}
SKIPPED = set()   # panels not built: their index or a field they need has no data


def _missing(index_id, fields):
    """What a panel needs that the data does not have yet ([] = buildable)."""
    title = TITLE_OF.get(index_id)
    if title not in AVAIL:
        return [f"{title} index"]
    return [f for f in fields if f not in FIELDS[title]]


def _skip(oid, title, missing):
    SKIPPED.add(oid)
    print(f"  panel '{title}' left out: no {', '.join(missing)} yet")


def vis(vid, title, index_id, vtype, aggs, query="", params=None, refs=None, desc="",
        needs=None):
    """needs: (index id, [fields]) for panels whose index is not index_id
    (input controls). A panel whose index or fields have no data yet is not
    built and left off its board — never a "Could not locate" panel."""
    if index_id or needs:
        nid, nfields = needs or (index_id, [a["params"]["field"] for a in aggs
                                            if a.get("params", {}).get("field")])
        missing = _missing(nid, nfields)
        if missing:
            _skip(vid, title, missing)
            return vid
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
                       "extended_bounds": {}, "customLabel": "Time"}}


ATTACK = 'verdict.keyword : "attack"'
EXPLAINED = "explanation.method : *"
TABLE = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
         "showTotal": False, "totalFunc": "sum", "percentageCol": ""}


def kpi(ranges=None, scheme="Green to Red", size=30):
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


# 3. shared pieces -------------------------------------------------------------
V, S = "visualization", "search"


def has(title, *names):
    return all(n in FIELDS.get(title, ()) for n in names)


def incident_scores(first_id):
    """Score columns for incident tables: score.max is set on D28-opened
    incidents and null on rule incidents, which carry the D28 advisory
    score instead. Each column only when the index has the field."""
    cols = [("score.max", "Top D28 score"), ("d28_advisory.max_fused", "D28 near rule")]
    return [metric(str(first_id + n), "max", f, label)
            for n, (f, label) in enumerate(c for c in cols if has("nids-incidents", c[0]))]


# The Rules board appears once a rule incident has been indexed (rules-first
# runs: --rules --d28-role advisory); before that its fields do not exist.
RULES_ON = has("nids-incidents", "rule.engine.keyword", "d28_advisory.priority.keyword")
BOARDS = [("nids-rules", "Rules")] if RULES_ON else []
BOARDS += [("nids-alarms", "D28 scores"),
          ("nids-incidents-correlation", "Incidents & correlation"),
          ("nids-gate-review", "Gate review"),
          ("nids-engine-compare", "Engine vs D28"),
          ("nids-sensor-runs", "Sensor & runs")]
if "nids-app" in AVAIL:       # the Logs tab appears once app logs arrive
    BOARDS.append(("nids-logs", "Logs"))

ACT = [{"from": 0, "to": 1}, {"from": 1, "to": 10**9}]   # 0 calm, >= 1 red
LATENCY = [{"from": 0, "to": 20}, {"from": 20, "to": 50}, {"from": 50, "to": 10**9}]


def header(board, purpose):
    """Tab strip naming every board (current one in bold, not a link) and
    one sentence on what this board is for."""
    cells = [f"**{t}**" if b == board else f"[{t}](/app/dashboards#/view/{b})"
             for b, t in BOARDS]
    md = ("| " + " | ".join(cells) + " |\n|" + ":--|" * len(cells) + "\n\n" + purpose)
    vid = f"nids-v-head-{board}"
    vis(vid, "Board header", None, "markdown", [], "",
        {"markdown": md, "fontSize": 12, "openLinksInNewTab": False})
    return vid


def search(sid, title, index_id, columns, query="", desc=""):
    if TITLE_OF.get(index_id) not in AVAIL:
        _skip(sid, title, [f"{TITLE_OF.get(index_id)} index"])
        return sid
    columns = [c for c in columns if c in FIELDS[TITLE_OF[index_id]]] or ["_source"]
    call("POST", f"/api/saved_objects/search/{sid}?overwrite=true", {
        "attributes": {
            "title": title, "columns": columns,
            "sort": [["@timestamp", "desc"]], "description": desc, "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": query, "language": "kuery"}, "filter": [],
                "indexRefName": INDEX_REF})}},
        "references": [{"name": INDEX_REF, "type": "index-pattern", "id": index_id}]})
    return sid


def tile(vid, title, index_id, label, query="", agg=None, ranges=None):
    """Number tile. ranges=ACT turns the number red at >= 1 (act-now
    numbers only); everything else stays neutral."""
    vis(vid, title, index_id, "metric", [agg or count(label=label)], query, kpi(ranges))
    return vid


def fused_hist(i="2"):
    return {"id": i, "enabled": True, "type": "histogram", "schema": "segment",
            "params": {"field": "fused", "interval": 0.05, "min_doc_count": False,
                       "has_extended_bounds": False, "extended_bounds": {},
                       "customLabel": "Fused score"}}


def dashboard(did, title, desc, purpose, rows, time_from="now-24h"):
    """rows: (object id, type, x, y, w, h) on the 48-column grid, y counted
    below the header strip. Panel titles are always shown except on the
    header itself."""
    layout = [(header(did, purpose), V, 0, 0, 48, 5, False)] + \
             [(o, t, x, y + 5, w, h, True) for (o, t, x, y, w, h) in rows
              if o not in SKIPPED]
    panels, refs = [], []
    for n, (oid, otype, x, y, w, h, show_title) in enumerate(layout):
        pid = str(n + 1)
        panels.append({"version": "2.0.0", "panelIndex": pid,
                       "embeddableConfig": {} if show_title else {"hidePanelTitles": True},
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
                       "panelRefName": f"panel_{n}"})
        refs.append({"name": f"panel_{n}", "type": otype, "id": oid})
    call("POST", f"/api/saved_objects/dashboard/{did}?overwrite=true", {
        "attributes": {
            "title": title, "description": desc,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 60000},
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                {"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs})
    print(f"{len(layout):2d} panels -> {OSD}/app/dashboards#/view/{did}  ({title})")


ATTACK = 'verdict.keyword : "attack"'
EXPLAINED = "explanation.method : *"

# 4a. Rules ---------------------------------------------------------------------
RULE_INC = "rule.engine : *"
if RULES_ON:
    tile("nids-ru-k-inc", "Rule incidents", INC, "Suricata + Zeek", RULE_INC, ranges=ACT)
    tile("nids-ru-k-high", "High priority", INC, "D28 also scored attack",
         'd28_advisory.priority.keyword : "high"', ranges=ACT)
    tile("nids-ru-k-sur", "Suricata", INC, "incidents", 'rule.engine.keyword : "suricata"')
    tile("nids-ru-k-zeek", "Zeek", INC, "incidents", 'rule.engine.keyword : "zeek"')
    tile("nids-ru-k-d28", "D28 attack scores", DEC, "advisory, no incident", ATTACK)
    vis("nids-ru-time", "Rule incidents over time, by engine", INC, "histogram",
        [count(label="Incidents"), date_hist(),
         terms("3", "rule.engine.keyword", 2, "group", label="Engine")],
        RULE_INC, xy(y_title="Incidents", legend_pos="top"),
        desc="Suricata: alerts of severity 1-2, no ET INFO / ET POLICY, plus the local "
             "dnscat2 rules. Zeek: address / port scans, SSH and FTP brute force.")
    vis("nids-ru-prio", "D28 priority of rule incidents", INC, "pie",
        [count(label="Incidents"),
         terms("2", "d28_advisory.priority.keyword", 3, "segment", label="Priority")],
        RULE_INC, donut("bottom"),
        desc="high: D28 scored the same pair (or scanner) >= 0.99 within 120 s of the "
             "incident. medium: >= 0.95. none: D28 saw nothing unusual. Open high first.")
    vis("nids-ru-rules", "Rules that opened incidents", INC, "table",
        [count(label="Incidents"), terms("2", "rule.id", 15, label="Rule"),
         terms("3", "rule.msg.keyword", 1, label="Message"),
         metric("4", "sum", "n_decisions", "Alerts"),
         metric("5", "max", "d28_advisory.max_fused", "Highest D28")],
        RULE_INC, TABLE,
        desc="Rule = Suricata sid or Zeek note; Message is one example (a Zeek message "
             "names the host). Alerts = rule hits grouped into the incidents. Highest "
             "D28 is empty when D28 scored nothing near the incident.")
    vis("nids-ru-pairs", "Rule incidents by host pair", INC, "table",
        [count(label="Incidents"), terms("2", "src_ip.keyword", 10, label="Source"),
         terms("3", "dst_ip.keyword", 5, label="Destination"),
         terms("4", "rule.msg.keyword", 3, label="Rule"),
         metric("5", "max", "d28_advisory.max_fused", "Highest D28")],
        RULE_INC, TABLE,
        desc="Destination * is a Zeek address scan: one incident per scanning host.")
    search("nids-ru-s-inc", "Latest rule incidents", INC,
           ["incident_id", "rule.engine", "rule.msg", "src_ip", "dst_ip", "dst_ports_seen",
            "d28_advisory.priority", "d28_advisory.max_fused", "n_decisions", "close_reason"],
           RULE_INC, desc="Newest first. One row per incident (source, destination, rule).")
    rule_rows = [
        ("nids-ru-k-inc", V, 0, 0, 10, 8), ("nids-ru-k-high", V, 10, 0, 10, 8),
        ("nids-ru-k-sur", V, 20, 0, 9, 8), ("nids-ru-k-zeek", V, 29, 0, 9, 8),
        ("nids-ru-k-d28", V, 38, 0, 10, 8),
        ("nids-ru-time", V, 0, 8, 30, 13), ("nids-ru-prio", V, 30, 8, 18, 13),
        ("nids-ru-rules", V, 0, 21, 28, 14), ("nids-ru-pairs", V, 28, 21, 20, 14),
    ]
    y = 35
    if has("nids-rule-alerts", "rule.engine.keyword", "rule.id", "rule.msg.keyword"):
        vis("nids-ru-alerts", "Accepted alerts over time, by engine", RAL, "histogram",
            [count(label="Alerts"), date_hist(),
             terms("3", "rule.engine.keyword", 2, "group", label="Engine")],
            "", xy(y_title="Alerts", legend_pos="top"),
            desc="Every alert that passed the product policy (rule_alerts.jsonl). Rejected "
                 "alerts are only counted, per run, on Sensor & runs.")
        vis("nids-ru-alert-rules", "Accepted alerts by rule", RAL, "table",
            [count(label="Alerts"), terms("2", "rule.id", 15, label="Rule"),
             terms("5", "rule.msg.keyword", 1, label="Message"),
             {"id": "3", "enabled": True, "type": "cardinality", "schema": "metric",
              "params": {"field": "attrs.src_ip.keyword", "customLabel": "Sources"}},
             {"id": "4", "enabled": True, "type": "cardinality", "schema": "metric",
              "params": {"field": "attrs.dst_ip.keyword", "customLabel": "Destinations"}}],
            "", TABLE)
        rule_rows += [("nids-ru-alerts", V, 0, y, 30, 12),
                      ("nids-ru-alert-rules", V, 30, y, 18, 12)]
        y += 12
    rule_rows.append(("nids-ru-s-inc", S, 0, y, 48, 13))
    dashboard("nids-rules", "NIDS rules",
              "Incidents opened by Suricata and Zeek rules, ranked by the D28 advisory score.",
              "What reaches you: every incident here was opened by a Suricata or Zeek rule. "
              "D28 does not open incidents; its priority says which to open first.",
              rule_rows, time_from="now-7d")
else:
    print("skipped NIDS rules: no rule incident indexed yet (run again after one closes)")

# 4b. D28 scores ----------------------------------------------------------------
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
vis("nids-v-controls", "Narrow every panel to", None, "input_control_vis", [], "",
    {"controls": controls, "updateFiltersOnChange": True, "useTimeFilter": True,
     "pinFilters": False}, refs=control_refs, needs=(DEC, [f for f, _ in CONTROL_FIELDS]),
    desc="Pick a destination, port, source or route; every panel on the board follows.")

tile("nids-v-alarms", "Attack scores", DEC, "advisory, no incident", ATTACK)
tile("nids-v-incidents", "Incidents", INC, "closed")
tile("nids-v-explained", "Explained", DEC, "with a reason", EXPLAINED)
tile("nids-v-degraded", "Degraded", DEC, "scored without Suricata", "degraded : true",
     ranges=ACT)

vis("nids-v-timeline", "Attack scores over time, by route", DEC, "histogram",
    [count(label="Attack scores"), date_hist(), terms("3", "route.keyword", 5, "group")],
    ATTACK, xy(y_title="Attack scores", legend_pos="top"),
    desc="confident_attack: fused >= 0.99 or multimodz alarm outside the gray zone. "
         "uncertain: fused 0.95-0.99 or out-of-distribution features.")
vis("nids-v-services", "Destinations D28 scored attack", DEC, "table",
    [count(label="Attack scores"), terms("2", "attrs.dst_ip.keyword", 15, label="Destination"),
     terms("3", "attrs.dst_port.keyword", 3, label="Port"),
     metric("4", "max", "fused", "Highest fused")], ATTACK, TABLE)
vis("nids-v-heatmap", "When each destination scored attack", DEC, "heatmap",
    [count(label="Attack scores"), date_hist("2", "segment"),
     terms("3", "attrs.dst_ip.keyword", 12, "group", label="Destination")],
    ATTACK, {"type": "heatmap", "addTooltip": True, "addLegend": True, "enableHover": True,
             "legendPosition": "right", "times": [], "colorsNumber": 5,
             "colorSchema": "Yellow to Red", "setColorRange": False, "colorsRange": [],
             "invertColors": False, "percentageMode": False,
             "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                            "scale": {"type": "linear", "defaultYExtents": False},
                            "labels": {"show": False, "rotate": 0, "overwriteColor": False,
                                       "color": "black"}}]},
    desc="A steady band is a recurring service; a short hot block is a burst worth opening.")
vis("nids-v-summaries", "Most common explanations", DEC, "table",
    [count(label="Decisions"), terms("2", "explanation.summary.keyword", 20, label="Explanation")],
    "explanation.summary : *", TABLE,
    desc="From live --explain blocks. A feature that is normally constant in its cluster "
         "usually points at a model-data quirk, not new traffic. Explanations are evidence, "
         "not proof of cause; for family-level attribution run nids.cli explain.")
vis("nids-v-mmz", "Features the multimodz specialist flagged", DEC, "histogram",
    [count(label="Decisions"),
     terms("2", "explanation.multimodz.top.feature.keyword", 10, "segment", label="Feature")],
    "explanation.multimodz.alarm : true",
    xy(horizontal=True, legend=False, y_title="Decisions with the feature in its top 3"))
vis("nids-v-drivers", "Detector percentiles on explained decisions", DEC, "histogram",
    [metric(str(i + 1), "avg", f"explanation.drivers.{d}", d)
     for i, d in enumerate(["lof", "gmm_5", "gmm_10", "gmm_50", "multimodz"])],
    EXPLAINED, xy(mode="normal", y_title="Mean percentile", legend_pos="top"))
vis("nids-v-terms", "What makes up the fused score", DEC, "histogram",
    [metric(str(i + 1), "avg", f"explanation.fused_terms.{d}", d)
     for i, d in enumerate(["lof", "gmm_5", "gmm_10", "gmm_50"])],
    EXPLAINED, xy(mode="normal", y_title="Mean weighted term", legend_pos="top"),
    desc="Weights: lof 0.35, gmm_5 0.25, gmm_50 0.20, gmm_10 0.20.")
vis("nids-v-fused-hist", "Fused score of attack scores", DEC, "histogram",
    [count(label="Attack scores"), fused_hist()],
    ATTACK, xy(legend=False, y_title="Attack scores", x_title="Fused score"),
    desc="Bars below 0.99 are multimodz-only alarms; the gate's D37 rule targets those "
         "under 0.90.")
vis("nids-v-sources", "Source hosts", DEC, "table",
    [count(label="Attack scores"), terms("2", "attrs.src_ip.keyword", 15, label="Source host"),
     {"id": "3", "enabled": True, "type": "cardinality", "schema": "metric",
      "params": {"field": "attrs.dst_ip.keyword", "customLabel": "Destinations"}}],
    ATTACK, TABLE, desc="Many destinations from one source suggests scanning; see sweep "
                        "events on Incidents & correlation.")
vis("nids-v-inc-services", "Incidents by destination", INC, "table",
    [count(label="Incidents"), terms("2", "dst_ip.keyword", 15, label="Destination"),
     terms("3", "signature.keyword", 3, label="Signature"),
     metric("4", "sum", "n_decisions", "Decisions")] + incident_scores(5),
    "", TABLE)
search("nids-s-incidents", "Latest incidents", INC,
       ["incident_id", "src_ip", "dst_ip", "signature", "rule.msg", "n_decisions", "score.max",
        "d28_advisory.priority", "close_reason", "correlation.background_suspect",
        "explanation.summary"],
       desc="Newest first. background_suspect true = demoted by the background tagger.")

dashboard("nids-alarms", "NIDS D28 scores",
          "Frozen D28 detector scores, their explanations and the hosts involved.",
          "What the frozen D28 detector scored as attack and why. Advisory: with "
          "--d28-role advisory D28 opens no incident on its own; it ranks the rule "
          "incidents on the Rules board (D28 priority).", [
    ("nids-v-alarms", V, 0, 0, 8, 8), ("nids-v-incidents", V, 8, 0, 8, 8),
    ("nids-v-explained", V, 16, 0, 8, 8), ("nids-v-degraded", V, 24, 0, 8, 8),
    ("nids-v-controls", V, 32, 0, 16, 8),
    ("nids-v-timeline", V, 0, 8, 30, 13), ("nids-v-services", V, 30, 8, 18, 13),
    ("nids-v-heatmap", V, 0, 21, 48, 13),
    ("nids-v-summaries", V, 0, 34, 28, 14), ("nids-v-mmz", V, 28, 34, 20, 14),
    ("nids-v-drivers", V, 0, 48, 16, 12), ("nids-v-terms", V, 16, 48, 16, 12),
    ("nids-v-fused-hist", V, 32, 48, 16, 12),
    ("nids-v-sources", V, 0, 60, 18, 14), ("nids-v-inc-services", V, 18, 60, 30, 14),
    ("nids-s-incidents", S, 0, 74, 48, 13),
])

# 5. Incidents & correlation ---------------------------------------------------
SHOWN = "not correlation.background_suspect : true"
DEMOTED = "correlation.background_suspect : true"
tile("nids-ic-k-inc", "Incidents", INC, "closed")
tile("nids-ic-k-shown", "Shown to SOC", INC, "not background", SHOWN, ranges=ACT)
tile("nids-ic-k-demoted", "Demoted", INC, "tagged background", DEMOTED)
tile("nids-ic-k-corrob", "Corroborated", INC, "kept by evidence",
     "correlation.corroborated_by : *")
tile("nids-ic-k-sweeps", "Scans", COR, "sweep events", 'type.keyword : "sweep_event"',
     ranges=ACT)
tile("nids-ic-k-beacons", "Beacon pairs", COR, "experimental", 'type.keyword : "beacon_pair"')

vis("nids-ic-shown-time", "Incidents over time, shown vs demoted", INC, "histogram",
    [count(label="Incidents"), date_hist(),
     {"id": "3", "enabled": True, "type": "filters", "schema": "group",
      "params": {"filters": [{"input": {"query": SHOWN, "language": "kuery"}, "label": "Shown"},
                             {"input": {"query": DEMOTED, "language": "kuery"},
                              "label": "Demoted"}]}}],
    "", xy(y_title="Incidents", legend_pos="top"),
    desc="Demoted = the background tagger matched burst_repeat (5 closes in 10 min) or "
         "long_persistent (group alive 30 min). Demoted incidents are never deleted; an "
         "incident backed by the channel's own sweep, beacon or DNS evidence is never "
         "demoted.")
vis("nids-ic-close", "How incidents closed", INC, "pie",
    [count(label="Incidents"), terms("2", "close_reason.keyword", 5, "segment",
                                     label="Close reason")], "", donut("bottom"),
    desc="gap: 60 s without a new attack decision. lifetime: 15 min cap. "
         "end_of_run: the service stopped.")
vis("nids-ic-pairs", "Shown incidents by host pair", INC, "table",
    [count(label="Incidents"), terms("2", "src_ip.keyword", 10, label="Source"),
     terms("3", "dst_ip.keyword", 5, label="Destination"),
     metric("4", "sum", "n_decisions", "Decisions")] + incident_scores(5),
    SHOWN, TABLE)
vis("nids-ic-sig", "Incidents over time, by signature", INC, "histogram",
    [count(label="Incidents"), date_hist(),
     terms("3", "signature.keyword", 5, "group", label="Signature")],
    "", xy(y_title="Incidents", legend_pos="top"))
vis("nids-ic-sweeps", "Scans (sweep events)", COR, "table",
    [count(label="Events"), terms("2", "src_ip.keyword", 10, label="Scanner"),
     terms("3", "kind.keyword", 2, label="Kind"),
     metric("4", "max", "n_distinct_ports", "Ports"), metric("5", "max", "n_distinct_ips", "Hosts"),
     metric("6", "sum", "verdict_mix.attack", "Attack verdicts")],
    'type.keyword : "sweep_event"', TABLE,
    desc="One source touching 50 or more ports (vertical) or hosts (horizontal) within 60 s. "
         "Attack verdicts can be 0: bare SYN probes often score normal per flow.")
vis("nids-ic-beacons", "Beacon pairs", COR, "table",
    [count(label="Fires"), terms("2", "client_ip.keyword", 10, label="Client"),
     terms("3", "server_ip.keyword", 5, label="Server"),
     terms("4", "service_port.keyword", 3, label="Port"),
     metric("5", "avg", "median_fused", "Median fused")],
    'type.keyword : "beacon_pair"', TABLE,
    desc="Experimental. A pair whose fused score holds steady at 0.980-0.990, the shape of "
         "the dnscat2 tunnel. Re-fires at most every 15 min. Never alert on a beacon alone.")
vis("nids-ic-tags", "Background tags over time, by rule", COR, "histogram",
    [count(label="Tags"), date_hist(), terms("3", "rule.keyword", 3, "group", label="Rule")],
    'type.keyword : "background_tag"', xy(y_title="Tags", legend_pos="top"))
vis("nids-ic-tag-groups", "Most-demoted groups", COR, "table",
    [count(label="Tags"), terms("2", "group_key.keyword", 12, label="Group")],
    'type.keyword : "background_tag"', TABLE,
    desc="Group = source, destination, reason, protocol. A group at the top is recurring "
         "traffic; check it once, then let the tagger keep it quiet.")
search("nids-s-corr-events", "Correlation events", COR,
       ["type", "event_id", "kind", "src_ip", "client_ip", "server_ip", "n_distinct_ports",
        "n_distinct_ips", "median_fused"], 'not type.keyword : "background_tag"',
       desc="Sweeps, beacons and unexpected-DNS events, newest first. Tags are excluded.")

dashboard("nids-incidents-correlation", "NIDS incidents & correlation",
          "Incidents shown vs demoted, scans, beacon pairs and background tags.",
          "What reaches you: incidents not tagged as background, plus the correlation "
          "events. Demoted incidents stay searchable here.", [
    ("nids-ic-k-inc", V, 0, 0, 8, 8), ("nids-ic-k-shown", V, 8, 0, 8, 8),
    ("nids-ic-k-demoted", V, 16, 0, 8, 8), ("nids-ic-k-corrob", V, 24, 0, 8, 8),
    ("nids-ic-k-sweeps", V, 32, 0, 8, 8), ("nids-ic-k-beacons", V, 40, 0, 8, 8),
    ("nids-ic-shown-time", V, 0, 8, 30, 13), ("nids-ic-close", V, 30, 8, 18, 13),
    ("nids-ic-pairs", V, 0, 21, 24, 14), ("nids-ic-sig", V, 24, 21, 24, 14),
    ("nids-ic-sweeps", V, 0, 35, 24, 13), ("nids-ic-beacons", V, 24, 35, 24, 13),
    ("nids-ic-tags", V, 0, 48, 30, 12), ("nids-ic-tag-groups", V, 30, 48, 18, 12),
    ("nids-s-corr-events", S, 0, 60, 48, 12),
], time_from="now-7d")

# 6. Gate review ---------------------------------------------------------------
tile("nids-gr-k-all", "Would drop", GATE, "attack decisions")
tile("nids-gr-k-mm", "D37 floor", GATE, "multimodz, fused < 0.90",
     'rule.keyword : "mm_floor"')
tile("nids-gr-k-mc", "D38 multicast", GATE, "multicast or broadcast", 'rule.keyword : "mcast"')
tile("nids-gr-k-att", "All attack decisions", DEC, "for comparison", ATTACK)
vis("nids-gr-time", "Would-drop decisions over time, by rule", GATE, "histogram",
    [count(label="Decisions"), date_hist(), terms("3", "rule.keyword", 2, "group", label="Rule")],
    "", xy(y_title="Decisions", legend_pos="top"))
vis("nids-gr-fused", "Fused score of would-drop decisions", GATE, "histogram",
    [count(label="Decisions"), fused_hist()],
    "", xy(legend=False, y_title="Decisions", x_title="Fused score"),
    desc="D37 only ever drops below 0.90. The tall bar near 0.97+ is D38 multicast traffic.")
vis("nids-gr-dests", "Would-drop destinations", GATE, "table",
    [count(label="Decisions"), terms("2", "dst_ip.keyword", 15, label="Destination"),
     terms("3", "dst_port.keyword", 3, label="Port"), terms("4", "rule.keyword", 2, label="Rule"),
     metric("5", "max", "fused", "Highest fused")], "", TABLE,
    desc="Scan this list for anything you would want as an incident. If there is none "
         "after 7 days, the gate can move to enforce.")
search("nids-s-gate", "Gate log", GATE, ["ts", "rule", "dst_ip", "dst_port", "fused", "mode", "key"],
       desc="Every would-drop decision, newest first. mode shadow = nothing was dropped.")
gate_rows = [
    ("nids-gr-k-all", V, 0, 0, 12, 8), ("nids-gr-k-mm", V, 12, 0, 12, 8),
    ("nids-gr-k-mc", V, 24, 0, 12, 8), ("nids-gr-k-att", V, 36, 0, 12, 8),
    ("nids-gr-time", V, 0, 8, 30, 13), ("nids-gr-fused", V, 30, 8, 18, 13),
    ("nids-gr-dests", V, 0, 21, 48, 13),
    ("nids-s-gate", S, 0, 34, 48, 12),
]
if "nids-triage" in AVAIL:
    vis("nids-gr-tri", "Triage changes, by rule", TRI, "table",
        [count(label="Decisions"), terms("2", "rule_id.keyword", 15, label="Rule"),
         terms("3", "kind.keyword", 2, label="Kind"),
         terms("4", "triage_route.keyword", 2, label="New route")], "", TABLE,
        desc="ALLOW rules move known-benign normal or uncertain decisions to "
             "confident_normal. IOC rules turn any decision touching a known-bad "
             "indicator into an incident.")
    gate_rows.append(("nids-gr-tri", V, 0, 46, 48, 12))
dashboard("nids-gate-review", "NIDS gate review",
          "What the D37/D38 incident gate would drop in shadow mode (7-day review).",
          "The incident gate runs in shadow mode: these attack decisions would be kept out "
          "of incidents. Nothing is dropped yet. Switch to enforce only after a 7-day review "
          "finds nothing here you would want as an incident.", gate_rows, time_from="now-7d")

# 7. Engine vs D28 -------------------------------------------------------------
tile("nids-en-k-scored", "Scored by engine", ENG, "decisions", "scored : true")
tile("nids-en-k-attack", "Engine attacks", ENG, "both models agree",
     'ensemble.verdict.keyword : "attack"')
tile("nids-en-k-both", "Both say attack", ENGREP, "",
     agg=metric("1", "sum", "agreement.both_attack", "NIDS and engine"))
tile("nids-en-k-d28", "D28 only", ENGREP, "",
     agg=metric("1", "sum", "agreement.d28_only", "NIDS alarmed alone"))
tile("nids-en-k-eng", "Engine only", ENGREP, "",
     agg=metric("1", "sum", "agreement.engine_only", "engine alarmed alone"))
vis("nids-en-time", "Engine verdicts over time", ENG, "histogram",
    [count(label="Decisions"), date_hist(),
     terms("3", "ensemble.verdict.keyword", 2, "group", label="Verdict")],
    "", xy(y_title="Decisions", legend_pos="top"))
vis("nids-en-scores", "Mean model score over time", ENG, "histogram",
    [metric("1", "avg", "models.knn25_dist.score", "knn25_dist"),
     metric("3", "avg", "models.hist_gb.score", "hist_gb"), date_hist()],
    "scored : true", xy(mode="normal", y_title="Score", legend_pos="top"),
    desc="Each model alarms above its own frozen threshold (knn25_dist 0.614).")
vis("nids-en-runs", "Agreement per run", ENGREP, "table",
    [metric("1", "max", "scored", "Scored"),
     terms("2", "run_id.keyword", 15, label="Run", order_by="_key"),
     metric("3", "max", "agreement.both_attack", "Both"),
     metric("4", "max", "agreement.d28_only", "D28 only"),
     metric("5", "max", "agreement.engine_only", "Engine only"),
     metric("6", "max", "latency_ms.p99", "p99 ms")], "", TABLE)
vis("nids-en-alerts", "Flows the engine called attack", ENG, "table",
    [count(label="Decisions"), terms("2", "key.keyword", 15, label="Flow key"),
     metric("3", "max", "models.knn25_dist.score", "knn25"),
     metric("4", "max", "models.hist_gb.score", "hist_gb")],
    'ensemble.verdict.keyword : "attack"', TABLE,
    desc="Search the flow key on the Alarms board to see what the NIDS said about it.")
dashboard("nids-engine-compare", "NIDS engine vs D28",
          "Advisory engine sidecar verdicts and their agreement with the D28 detector.",
          "A second opinion from two supervised models that must both agree to say attack. "
          "Advisory only: it never changes a NIDS verdict.", [
    ("nids-en-k-scored", V, 0, 0, 10, 8), ("nids-en-k-attack", V, 10, 0, 10, 8),
    ("nids-en-k-both", V, 20, 0, 9, 8), ("nids-en-k-d28", V, 29, 0, 10, 8),
    ("nids-en-k-eng", V, 39, 0, 9, 8),
    ("nids-en-time", V, 0, 8, 24, 13), ("nids-en-scores", V, 24, 8, 24, 13),
    ("nids-en-runs", V, 0, 21, 24, 14), ("nids-en-alerts", V, 24, 21, 24, 14),
], time_from="now-7d")

# 8. Sensor & runs -------------------------------------------------------------
tile("nids-sr-k-runs", "Runs", RUNREP, "",
     agg={"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
          "params": {"field": "run_id.keyword", "customLabel": "service starts"}})
tile("nids-sr-k-flows", "Flows scored", RUNREP, "",
     agg=metric("1", "sum", "flows", "across runs"))
vis("nids-sr-k-lat", "Scoring latency", DEC, "metric",
    [metric("1", "percentiles", "scoring_latency_ms", "ms", percents=[95])], "",
    kpi(LATENCY))
tile("nids-sr-k-err", "Ingest errors", RUNREP, "",
     agg=metric("1", "sum", "ingest_errors.ingest_errors_total", "should stay 0"), ranges=ACT)
tile("nids-sr-k-degraded", "Degraded", DEC, "scored without Suricata", "degraded : true",
     ranges=ACT)
tile("nids-sr-k-drift", "Drift alarms", LOOP, "PSI over threshold",
     'type.keyword : "d7_trigger" and fires : true')
vis("nids-sr-runs", "Runs", RUNREP, "table",
    [metric("1", "max", "flows", "Flows"),
     terms("2", "run_id.keyword", 20, label="Run", order_by="_key"),
     metric("3", "max", "route_counts.confident_attack", "Attack"),
     metric("4", "max", "route_counts.uncertain", "Uncertain"),
     metric("5", "max", "aggregation.incidents", "Incidents"),
     metric("6", "max", "ingest_errors.ingest_errors_total", "Errors"),
     metric("7", "max", "budgets.scoring_p99_ms", "p99 ms")] +
    ([metric("8", "max", "rules.suricata.accepted", "Suricata alerts"),
      metric("9", "max", "rules.suricata.rejected.severity", "Suricata sev > 2"),
      metric("10", "max", "rules.zeek.accepted", "Zeek notices")]
     if has("nids-run-reports", "rules.suricata.accepted", "rules.zeek.accepted") else []),
    "", TABLE,
    desc="A new run starts at every service restart or network change. Incidents shows - "
         "while a run is still going; the final report fills it when the run stops. "
         "The rule columns (--rules runs) are accepted alerts per engine and Suricata "
         "alerts dropped for severity 3+.")
vis("nids-v-latency", "Scoring latency over time", DEC, "line",
    [metric("1", "percentiles", "scoring_latency_ms", "Latency", percents=[50, 95]), date_hist()],
    "", xy("line", mode="normal", y_title="ms", legend_pos="top"),
    desc="Should stay well under 50 ms at p95.")
vis("nids-v-volume", "Decisions scored over time", DEC, "area",
    [count(label="Decisions"), date_hist(), terms("3", "emitter.keyword", 5, "group",
                                                  label="Emitter")],
    "", xy("area", mode="stacked", y_title="Decisions", legend_pos="top"),
    desc="A gap means capture stopped. sweep = idle-flow timeout, flush = end of run.")
vis("nids-v-routes", "All decisions by route", DEC, "pie",
    [count(label="Decisions"), terms("2", "route.keyword", 5, "segment", label="Route")], "",
    donut("bottom"))
vis("nids-sr-psi", "Score drift (PSI) per check", LOOP, "histogram",
    [metric("1", "max", "psi.psi_fused", "PSI"), metric("3", "max", "psi.threshold", "threshold"),
     date_hist()], 'type.keyword : "d7_trigger"',
    xy(mode="normal", y_title="PSI of fused score", legend_pos="top"),
    desc="Drift is logged only; the model is never retrained (update_denied).")
vis("nids-sr-ifaces", "Capture interface changes", LOOP, "table",
    [count(label="Events"), terms("2", "type.keyword", 5, label="Event"),
     terms("3", "iface.keyword", 5, label="Interface"), terms("4", "to.keyword", 5, label="Moved to")],
    'type.keyword : "iface_selected" or type.keyword : "iface_changed"', TABLE)
dashboard("nids-sensor-runs", "NIDS sensor & runs",
          "Per-run reports, capture interface changes, drift and scoring health.",
          "Is the sensor capturing and scoring normally? One row per run below; errors and "
          "degraded scoring should stay at 0.", [
    ("nids-sr-k-runs", V, 0, 0, 8, 8), ("nids-sr-k-flows", V, 8, 0, 8, 8),
    ("nids-sr-k-lat", V, 16, 0, 8, 8), ("nids-sr-k-err", V, 24, 0, 8, 8),
    ("nids-sr-k-degraded", V, 32, 0, 8, 8), ("nids-sr-k-drift", V, 40, 0, 8, 8),
    ("nids-sr-runs", V, 0, 8, 48, 15),
    ("nids-v-latency", V, 0, 23, 24, 12), ("nids-v-volume", V, 24, 23, 24, 12),
    ("nids-v-routes", V, 0, 35, 14, 12), ("nids-sr-psi", V, 14, 35, 18, 12),
    ("nids-sr-ifaces", V, 32, 35, 16, 12),
], time_from="now-7d")

# 9. Logs -----------------------------------------------------------------------
PROBLEMS = 'level.keyword : "ERROR" or level.keyword : "CRITICAL"'
if "nids-app" in AVAIL:
    tile("nids-lg-k-errors", "Errors", APP, "ERROR or CRITICAL", PROBLEMS, ranges=ACT)
    tile("nids-lg-k-warn", "Warnings", APP, "WARNING", 'level.keyword : "WARNING"')
    tile("nids-lg-k-all", "Log records", APP, "all levels")
    vis("nids-lg-levels", "Log records over time, by level", APP, "histogram",
        [count(label="Records"), date_hist(), terms("3", "level.keyword", 5, "group",
                                                    label="Level")],
        "", xy(y_title="Records", legend_pos="top"),
        desc="A spike of WARNING or ERROR is where to start reading the records below.")
    vis("nids-lg-loggers", "Busiest modules", APP, "table",
        [count(label="Records"), terms("2", "logger.keyword", 15, label="Module"),
         terms("3", "level.keyword", 5, label="Level")], "", TABLE,
        desc="nids.* is the sensor, engine.* the advisory engine sidecar.")
    search("nids-lg-s-errors", "Latest problems", APP,
           ["level", "logger", "event", "msg", "exc.type", "run_id"], PROBLEMS,
           desc="Every ERROR and CRITICAL record, newest first; exc.traceback has the "
                "full stack.")
    search("nids-lg-s-all", "All records", APP, ["level", "logger", "event", "msg", "run_id"],
           desc="Filter by run_id, level, logger or event to follow one run or module.")
    dashboard("nids-logs", "NIDS logs",
              "Application log of the sensor and the engine sidecar (app.jsonl).",
              "What the software did: lifecycle, warnings and errors with tracebacks. "
              "Errors should stay at 0; filter by run_id, logger or event.", [
        ("nids-lg-k-errors", V, 0, 0, 16, 8), ("nids-lg-k-warn", V, 16, 0, 16, 8),
        ("nids-lg-k-all", V, 32, 0, 16, 8),
        ("nids-lg-levels", V, 0, 8, 30, 13), ("nids-lg-loggers", V, 30, 8, 18, 13),
        ("nids-lg-s-errors", S, 0, 21, 48, 12),
        ("nids-lg-s-all", S, 0, 33, 48, 14),
    ])

# 10. retire saved objects from earlier layouts (404 = already gone) -----------
OBSOLETE = ["nids-v-header", "nids-v-sec-what", "nids-v-sec-why", "nids-v-sec-who",
            "nids-v-sec-health", "nids-v-corr-count", "nids-v-latency-kpi", "nids-v-corr-rules",
            "nids-ic-intro", "nids-ic-sec-inc", "nids-ic-sec-corr", "nids-gr-intro",
            "nids-gr-sec-tri", "nids-en-intro", "nids-sr-intro", "nids-sr-k-dup", "nids-sr-loop"] + \
           [f"nids-v-nav-{b}" for b, _ in BOARDS]
for oid in OBSOLETE:
    try:
        call("DELETE", f"/api/saved_objects/visualization/{oid}")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise

# 11. advanced settings ---------------------------------------------------------
call("POST", "/api/opensearch-dashboards/settings",
     {"changes": {"courier:ignoreFilterIfFieldNotInIndex": True, "theme:darkMode": True}})
