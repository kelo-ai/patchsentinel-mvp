"""SARIF 2.1.0 export (E9-US2): one result per finding, readable by GitHub code scanning."""

_LEVEL = {"high": "error", "review": "warning"}


def to_sarif(report: dict) -> dict:
    rule_id = (report.get("spec") or {}).get("guard_call") or (report.get("spec") or {}).get("cwe") or "patchsentinel"
    results = []
    for f in report.get("findings", []):
        results.append({
            "ruleId": f"patchsentinel/{rule_id}",
            "level": _LEVEL.get(f.get("confidence"), "note"),
            "message": {"text": f"{f['type']}: {f['code']} (confidence: {f.get('confidence')}, {f['near']}, {f['kind']})"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"]},
                                                "region": {"startLine": f["line"]}}}],
        })
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "PatchSentinel", "informationUri": "https://github.com/kelo-ai/patchsentinel-mvp",
                                          "rules": [{"id": f"patchsentinel/{rule_id}",
                                                     "shortDescription": {"text": (report.get("spec") or {}).get("invariant", "")}}]}},
                      "results": results}]}
