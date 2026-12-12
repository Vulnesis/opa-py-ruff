# SPDX-License-Identifier: Apache-2.0
# Ruff rule N806 (pep8-naming): non lowercase variable in function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n806

import rego.v1

metadata := {
	"id": "RUFF-N806",
	"name": "non lowercase variable in function",
	"description": "Variable `<value>` in function should be lowercase",
	"help_uri": "https://docs.astral.sh/ruff/rules/non-lowercase-variable-in-function/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N806",
	"ruff_linter": "pep8-naming",
	"ruff_name": "non-lowercase-variable-in-function",
	"ruff_since": "v0.0.89",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
