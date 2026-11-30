"""Run the static tier on each candidate commit; full scan only where a rule was verified."""
import json
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from patchsentinel import rulegen, templates, gitutil, pycode  # noqa: E402
from patchsentinel.scan import audit  # noqa: E402

root, cands, out_path = Path(sys.argv[1]), json.load(open(sys.argv[2])), sys.argv[3]
results = []
for c in cands:
    repo, t0 = str(root / c["repo"]), time.time()
    row = dict(c)
    try:
        syn = rulegen.synthesize(repo, c["sha"], use_llm=False)
        row.update(verified=syn["verified"], tier=syn["tier"], reason=syn["reason"],
                   spec=(syn["spec"] or {}).get("cwe"), shape=(syn["spec"] or {}).get("shape"),
                   fixed_functions=sum(len(v) for v in syn["fixed_functions"].values()),
                   tried=[(t["rule_id"], t["reason"]) for t in syn["tried"]])
        if syn["verified"]:
            rep = audit(repo, c["sha"], use_llm=False)
            row["findings"] = [{k: f[k] for k in ("rank", "path", "line", "function", "kind", "near", "code")}
                               for f in rep["findings"]]
            row["guard"] = {k: rep["spec"].get(k) for k in ("guard_call", "guard_sinks", "other_checks", "trusted_params")}
            row["rule_id"] = rulegen._rule_id(rep["rule_yaml"])
            row["warnings"] = len(rep["warnings"])
    except Exception as e:  # record the failure, keep going
        row.update(error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-600:])
    row["seconds"] = round(time.time() - t0, 1)
    results.append(row)
    status = row.get("error") or ("VERIFIED " + str(row.get("spec")) if row.get("verified") else "unverified: " + row.get("reason", ""))
    print(f"{c['repo'][:16]:16} {c['sha'][:8]} {row['seconds']:6}s  {status[:110]}", flush=True)
    json.dump(results, open(out_path, "w"), indent=1)
