# SPDX-License-Identifier: Apache-2.0
# Ruff rule B007 (flake8-bugbear): unused loop control variable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b007

import rego.v1

metadata := {
	"id": "RUFF-B007",
	"name": "unused loop control variable",
	"description": "Loop control variable `<value>` not used within loop body",
	"help_uri": "https://docs.astral.sh/ruff/rules/unused-loop-control-variable/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B007",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "unused-loop-control-variable",
	"ruff_since": "v0.0.84",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
