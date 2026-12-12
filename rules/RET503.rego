# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET503 (flake8-return): implicit return
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret503

import rego.v1

metadata := {
	"id": "RUFF-RET503",
	"name": "implicit return",
	"description": "Missing explicit `return` at the end of function able to return non-`None` value",
	"help_uri": "https://docs.astral.sh/ruff/rules/implicit-return/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-return", "ret"],
	"ruff_code": "RET503",
	"ruff_linter": "flake8-return",
	"ruff_name": "implicit-return",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
