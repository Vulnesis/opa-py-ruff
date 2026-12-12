# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0642 (Pylint): self or cls assignment
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0642

import rego.v1

metadata := {
	"id": "RUFF-PLW0642",
	"name": "self or cls assignment",
	"description": "Reassigned `{}` variable in <value> method",
	"help_uri": "https://docs.astral.sh/ruff/rules/self-or-cls-assignment/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW0642",
	"ruff_linter": "Pylint",
	"ruff_name": "self-or-cls-assignment",
	"ruff_since": "0.6.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
