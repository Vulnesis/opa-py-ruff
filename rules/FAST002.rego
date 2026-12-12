# SPDX-License-Identifier: Apache-2.0
# Ruff rule FAST002 (FastAPI): fast api non annotated dependency
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fast002

import rego.v1

metadata := {
	"id": "RUFF-FAST002",
	"name": "fast api non annotated dependency",
	"description": "FastAPI dependency without `Annotated`",
	"help_uri": "https://docs.astral.sh/ruff/rules/fast-api-non-annotated-dependency/",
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
	"ruff_code": "FAST002",
	"ruff_linter": "FastAPI",
	"ruff_name": "fast-api-non-annotated-dependency",
	"ruff_since": "0.8.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
