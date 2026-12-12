# SPDX-License-Identifier: Apache-2.0
# Ruff rule PIE794 (flake8-pie): duplicate class field definition
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pie794

import rego.v1

metadata := {
	"id": "RUFF-PIE794",
	"name": "duplicate class field definition",
	"description": "Class field `<value>` is defined multiple times",
	"help_uri": "https://docs.astral.sh/ruff/rules/duplicate-class-field-definition/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pie", "pie"],
	"ruff_code": "PIE794",
	"ruff_linter": "flake8-pie",
	"ruff_name": "duplicate-class-field-definition",
	"ruff_since": "v0.0.208",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
