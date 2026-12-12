"""Normalize duplicate-only SARIF arrays produced by govulncheck.

GitHub Code Scanning rejects identical entries in rule properties.tags and
result.stacks, although govulncheck may emit them. This intentionally does
not drop findings, stacks that differ, or vulnerability rules.
"""
import json
from pathlib import Path
import sys


def unique_structures(values):
    seen = set()
    output = []
    for value in values:
        fingerprint = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if fingerprint not in seen:
            seen.add(fingerprint)
            output.append(value)
    return output


def normalize_sarif(data):
    if data.get("version") != "2.1.0" or not isinstance(data.get("runs"), list):
        raise ValueError("Expected SARIF 2.1.0 with runs")
    removed = 0
    for run in data["runs"]:
        driver = run.get("tool", {}).get("driver", {})
        for rule in driver.get("rules", []):
            props = rule.get("properties", {})
            if isinstance(props.get("tags"), list):
                tags = props["tags"]
                props["tags"] = unique_structures(tags)
                removed += len(tags) - len(props["tags"])
        for result in run.get("results", []):
            if isinstance(result.get("stacks"), list):
                stacks = result["stacks"]
                result["stacks"] = unique_structures(stacks)
                removed += len(stacks) - len(result["stacks"])
    return removed


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/normalize_govulncheck_sarif.py <path>")
    path = Path(sys.argv[1])
    payload = json.loads(path.read_text(encoding="utf-8"))
    removed = normalize_sarif(payload)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Normalized SARIF; removed {removed} duplicate array elements without removing findings")


if __name__ == "__main__":
    main()
