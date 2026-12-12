# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM101 (flake8-simplify): duplicate isinstance call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim101

import rego.v1

metadata := {
	"id": "RUFF-SIM101",
	"name": "duplicate isinstance call",
	"description": "Multiple `isinstance` calls for `<value>`, merge into a single call",
	"help_uri": "https://docs.astral.sh/ruff/rules/duplicate-isinstance-call/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-simplify", "sim"],
	"ruff_code": "SIM101",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "duplicate-isinstance-call",
	"ruff_since": "v0.0.212",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
