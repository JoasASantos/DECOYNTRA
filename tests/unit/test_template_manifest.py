"""Template manifests: validation, safety checks, parameters and rendering."""

import copy

import pytest
from deception_sdk import BUILTIN_TEMPLATES, route_digest
from template_manifest import (
    DYNAMIC_TEMPLATES, ManifestError, blank_manifest, from_builtin, render_routes, resolve_params, dry_run, validate,
)


def good() -> dict:
    m = blank_manifest("synthetic_rest_api")
    m.update(name="Billing gateway", description="Synthetic billing API", tags=["billing", "api"], mitre=["T1595.002"],
             parameters=[{"key": "service_name", "label": "Service", "default": "billing-gw", "max_length": 40}])
    m["routes"]["/openapi.json"] = {"status": 200, "content_type": "application/json",
                                    "body": {"info": {"title": "{{service_name}} API"}}, "event": "api_enumeration"}
    m["routes"]["/portal"] = {"status": 200, "content_type": "text/html", "body": "<h1>{{service_name}}</h1>", "event": "reconnaissance"}
    return m


def test_valid_manifest_passes_and_normalises():
    v = validate(good())
    assert v["ok"], v["errors"]
    assert v["normalized"]["endpoint_prefix"] == "/internal/new-service"
    assert v["normalized"]["routes"]["/openapi.json"]["event"] == "api_enumeration"


def test_every_static_builtin_converts_to_a_valid_manifest():
    for tid, t in BUILTIN_TEMPLATES.items():
        if tid in DYNAMIC_TEMPLATES:
            continue
        v = validate(from_builtin(t))
        assert v["ok"], (tid, v["errors"])


@pytest.mark.parametrize("secret,label", [
    ("AKIAIOSFODNN7EXAMPLE", "AWS access key"),
    ("-----BEGIN RSA PRIVATE KEY-----", "private key"),
    ("ghp_" + "a" * 36, "GitHub token"),
    ("sk-ant-" + "b" * 30, "Anthropic key"),
])
def test_real_secret_formats_are_rejected(secret, label):
    m = good()
    m["routes"]["/.env"] = {"status": 200, "content_type": "text/plain", "body": f"KEY={secret}\n"}
    v = validate(m)
    assert not v["ok"]
    assert any(label in e for e in v["errors"])


def test_active_content_and_external_loads_are_rejected():
    m = good()
    m["routes"]["/portal"]["body"] = "<script>alert(1)</script>"
    assert any("active content" in e for e in validate(m)["errors"])
    m["routes"]["/portal"]["body"] = '<img src="https://tracker.example-corp.com/p.gif">'
    assert any("tracker.example-corp.com" in e for e in validate(m)["errors"])
    m["routes"]["/portal"]["body"] = '<a href="https://intranet.example.com/">home</a>'
    assert validate(m)["ok"]  # reserved example domain is fine


def test_mentions_and_emails_are_warnings_not_errors():
    m = good()
    m["routes"]["/portal"]["body"] = "Contact ops@acme-real.com or see https://status.acme-real.com"
    v = validate(m)
    assert v["ok"]
    assert any("acme-real.com" in w for w in v["warnings"])


def test_paths_prefixes_and_limits():
    m = good()
    m["endpoint_prefix"] = "/_internal/x"
    assert any("reserved" in e for e in validate(m)["errors"])
    m = good()
    m["routes"]["/../etc/passwd"] = {"status": 200, "content_type": "text/plain", "body": "x"}
    assert not validate(m)["ok"]
    m = good()
    m["routes"]["/big"] = {"status": 200, "content_type": "text/plain", "body": "x" * (70 * 1024)}
    assert any("limit" in e for e in validate(m)["errors"])
    m = good()
    m["routes"]["/x"] = {"status": 200, "content_type": "application/x-msdownload", "body": ""}
    assert not validate(m)["ok"]


def test_ai_categories_are_builtin_only():
    m = good()
    m["category"] = "llm_api"
    assert any("Category" in e for e in validate(m)["errors"])


def test_placeholders_must_match_parameters():
    m = good()
    m["routes"]["/x"] = {"status": 200, "content_type": "text/plain", "body": "{{undefined_key}}"}
    assert any("undefined_key" in e for e in validate(m)["errors"])
    m = good()
    m["parameters"].append({"key": "unused", "default": "", "max_length": 10})
    v = validate(m)
    assert v["ok"] and any("unused" in w for w in v["warnings"])


def test_render_escapes_html_and_substitutes_json_structurally():
    m = validate(good())["normalized"]
    routes = render_routes(m, {"service_name": '<b>"x"</b>'})
    assert routes["/portal"]["body"] == "<h1>&lt;b&gt;&quot;x&quot;&lt;/b&gt;</h1>"
    assert routes["/openapi.json"]["body"] == {"info": {"title": '<b>"x"</b> API'}}  # stays a JSON string value


def test_parameter_values_are_checked():
    m = validate(good())["normalized"]
    with pytest.raises(ManifestError):
        resolve_params(m, {"service_name": "x" * 41})
    with pytest.raises(ManifestError):
        resolve_params(m, {"nope": "1"})
    with pytest.raises(ManifestError):
        resolve_params(m, {"service_name": "AKIAIOSFODNN7EXAMPLE"})
    assert resolve_params(m, None) == {"service_name": "billing-gw"}


def test_dry_run_reports_checks_and_digest():
    result = dry_run(good())
    assert result["ok"]
    assert result["digest"]
    assert {r["path"] for r in result["routes"]} == {"/", "/openapi.json", "/portal"}
    bad = copy.deepcopy(good())
    bad["name"] = "x"
    assert not dry_run(bad)["ok"]


def test_route_digest_changes_with_content():
    a = route_digest("t", "/p", {}, {"/": {"body": "a"}})
    b = route_digest("t", "/p", {}, {"/": {"body": "b"}})
    assert a != b
    assert route_digest("t", "/p", {}) == route_digest("t", "/p", {}, None)
