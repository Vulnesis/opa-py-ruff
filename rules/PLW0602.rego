# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0602 (Pylint): global variable not assigned
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0602

import rego.v1

metadata := {
	"id": "RUFF-PLW0602",
	"name": "global variable not assigned",
	"description": "Using global for `<value>` but no assignment is done",
	"help_uri": "https://docs.astral.sh/ruff/rules/global-variable-not-assigned/",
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
	"ruff_code": "PLW0602",
	"ruff_linter": "Pylint",
	"ruff_name": "global-variable-not-assigned",
	"ruff_since": "v0.0.174",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
