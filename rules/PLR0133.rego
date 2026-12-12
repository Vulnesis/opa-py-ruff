# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR0133 (Pylint): comparison of constant
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr0133

import rego.v1

metadata := {
	"id": "RUFF-PLR0133",
	"name": "comparison of constant",
	"description": "Two constants compared in a comparison, consider replacing `<value> <value> <value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/comparison-of-constant/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plr"],
	"ruff_code": "PLR0133",
	"ruff_linter": "Pylint",
	"ruff_name": "comparison-of-constant",
	"ruff_since": "v0.0.221",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
