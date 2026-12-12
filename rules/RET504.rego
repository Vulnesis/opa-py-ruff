# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET504 (flake8-return): unnecessary assign
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret504

import rego.v1

metadata := {
	"id": "RUFF-RET504",
	"name": "unnecessary assign",
	"description": "Unnecessary assignment to `<value>` before `return` statement",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-assign/",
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
	"ruff_code": "RET504",
	"ruff_linter": "flake8-return",
	"ruff_name": "unnecessary-assign",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
