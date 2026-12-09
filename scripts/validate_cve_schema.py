#!/usr/bin/env python3
"""Validate a CVE record against the official CVE Record Format JSON schema.

    git clone --depth 1 https://github.com/CVEProject/cve-schema.git /tmp/cve-schema
    pip install jsonschema
    python scripts/validate_cve_schema.py /tmp/cve-schema/schema/docs/CVE_Record_Format_bundled.json \
        examples/cve-record-example.json
"""

import json
import sys

import jsonschema


def main(schema_path: str, record_path: str) -> int:
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    with open(record_path, encoding="utf-8") as fh:
        record = json.load(fh)
    validator = jsonschema.validators.validator_for(schema)(schema)
    errors = sorted(validator.iter_errors(record), key=lambda e: list(e.path))
    for err in errors:
        print(f"{'/'.join(map(str, err.path)) or '<root>'}: {err.message}")
    print("valid" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
