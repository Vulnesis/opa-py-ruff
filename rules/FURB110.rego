# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB110 (refurb): if exp instead of or operator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb110

import rego.v1

metadata := {
	"id": "RUFF-FURB110",
	"name": "if exp instead of or operator",
	"description": "Replace ternary `if` expression with `or` operator",
	"help_uri": "https://docs.astral.sh/ruff/rules/if-exp-instead-of-or-operator/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB110",
	"ruff_linter": "refurb",
	"ruff_name": "if-exp-instead-of-or-operator",
	"ruff_since": "0.15.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
