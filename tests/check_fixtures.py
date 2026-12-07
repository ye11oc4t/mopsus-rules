"""Check normalized events and captured header fixtures without network access."""
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]
catalog = json.loads((ROOT / "catalog.json").read_text())
for entry in catalog.values():
    assert (ROOT / entry["path"]).is_file()
    assert entry["mopsus_refs"] and all(re.fullmatch(r"MOPSUS-\d{4}-\d{4}", ref) for ref in entry["mopsus_refs"])

sigma = yaml.safe_load((ROOT / catalog["MOPSUS-SIGMA-0001"]["path"]).read_text())["detection"]
assert sigma["condition"] == "selection_destructive_action and selection_non_human_auth and not filter_interactive_mfa"
assert set(sigma["selection_destructive_action"]) == {"action|contains"}
assert set(sigma["selection_non_human_auth"]) == {"auth_type"}
nuclei = yaml.safe_load((ROOT / catalog["MOPSUS-NUCLEI-0001"]["path"]).read_text())
http, = nuclei["http"]
assert set(http) == {"matchers"}
matcher, = http["matchers"]
assert matcher["part"] == "header" and matcher["type"] == "regex"
for fixture in json.loads((ROOT / "tests/fixtures.json").read_text()):
    if fixture["kind"] == "sigma":
        event = fixture["input"]
        destructive = any(s in event["action"] for s in sigma["selection_destructive_action"]["action|contains"])
        identity = event["auth_type"] in sigma["selection_non_human_auth"]["auth_type"]
        interactive = all(event.get(k) == v for k, v in sigma["filter_interactive_mfa"].items())
        result = destructive and identity and not interactive
    else:
        result = any(re.search(regex, fixture["input"]) for regex in matcher["regex"])
    assert result == fixture["expected"], fixture
print("Passed rule catalog checks and all offline Python fixtures")
