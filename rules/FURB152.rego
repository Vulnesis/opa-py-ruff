# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB152 (refurb): math constant
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb152

import rego.v1

metadata := {
	"id": "RUFF-FURB152",
	"name": "math constant",
	"description": "Replace `<value>` with `math.<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/math-constant/",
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
	"ruff_code": "FURB152",
	"ruff_linter": "refurb",
	"ruff_name": "math-constant",
	"ruff_since": "v0.1.6",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
