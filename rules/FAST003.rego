# SPDX-License-Identifier: Apache-2.0
# Ruff rule FAST003 (FastAPI): fast api unused path parameter
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fast003

import rego.v1

metadata := {
	"id": "RUFF-FAST003",
	"name": "fast api unused path parameter",
	"description": "Parameter `<value>` appears in route path, but not in `<value>` signature",
	"help_uri": "https://docs.astral.sh/ruff/rules/fast-api-unused-path-parameter/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "fastapi", "fast"],
	"ruff_code": "FAST003",
	"ruff_linter": "FastAPI",
	"ruff_name": "fast-api-unused-path-parameter",
	"ruff_since": "0.10.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
