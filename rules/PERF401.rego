# SPDX-License-Identifier: Apache-2.0
# Ruff rule PERF401 (Perflint): manual list comprehension
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_perf401

import rego.v1

metadata := {
	"id": "RUFF-PERF401",
	"name": "manual list comprehension",
	"description": "Use <value> to create a transformed list",
	"help_uri": "https://docs.astral.sh/ruff/rules/manual-list-comprehension/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "perflint", "perf"],
	"ruff_code": "PERF401",
	"ruff_linter": "Perflint",
	"ruff_name": "manual-list-comprehension",
	"ruff_since": "v0.0.276",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
