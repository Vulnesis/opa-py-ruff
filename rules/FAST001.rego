# SPDX-License-Identifier: Apache-2.0
# Ruff rule FAST001 (FastAPI): fast api redundant response model
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fast001

import rego.v1

metadata := {
	"id": "RUFF-FAST001",
	"name": "fast api redundant response model",
	"description": "FastAPI route with redundant `response_model` argument",
	"help_uri": "https://docs.astral.sh/ruff/rules/fast-api-redundant-response-model/",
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
	"ruff_code": "FAST001",
	"ruff_linter": "FastAPI",
	"ruff_name": "fast-api-redundant-response-model",
	"ruff_since": "0.8.0",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
