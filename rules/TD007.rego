# SPDX-License-Identifier: Apache-2.0
# Ruff rule TD007 (flake8-todos): missing space after todo colon
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_td007

import rego.v1

metadata := {
	"id": "RUFF-TD007",
	"name": "missing space after todo colon",
	"description": "Missing space after colon in TODO",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-space-after-todo-colon/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-todos", "td"],
	"ruff_code": "TD007",
	"ruff_linter": "flake8-todos",
	"ruff_name": "missing-space-after-todo-colon",
	"ruff_since": "v0.0.269",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
