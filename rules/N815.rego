# SPDX-License-Identifier: Apache-2.0
# Ruff rule N815 (pep8-naming): mixed case variable in class scope
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n815

import rego.v1

metadata := {
	"id": "RUFF-N815",
	"name": "mixed case variable in class scope",
	"description": "Variable `<value>` in class scope should not be mixedCase",
	"help_uri": "https://docs.astral.sh/ruff/rules/mixed-case-variable-in-class-scope/",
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
	"ruff_code": "N815",
	"ruff_linter": "pep8-naming",
	"ruff_name": "mixed-case-variable-in-class-scope",
	"ruff_since": "v0.0.89",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
