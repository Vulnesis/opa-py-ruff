# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF017 (Ruff-specific rules): quadratic list summation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf017

import rego.v1

metadata := {
	"id": "RUFF-RUF017",
	"name": "quadratic list summation",
	"description": "Avoid quadratic list summation",
	"help_uri": "https://docs.astral.sh/ruff/rules/quadratic-list-summation/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "ruff-specific-rules", "ruf"],
	"ruff_code": "RUF017",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "quadratic-list-summation",
	"ruff_since": "v0.0.285",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
