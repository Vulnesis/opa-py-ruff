# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF019 (Ruff-specific rules): unnecessary key check
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf019

import rego.v1

metadata := {
	"id": "RUFF-RUF019",
	"name": "unnecessary key check",
	"description": "Unnecessary key check before dictionary access",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-key-check/",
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
	"ruff_code": "RUF019",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "unnecessary-key-check",
	"ruff_since": "v0.2.0",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
