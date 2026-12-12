# SPDX-License-Identifier: Apache-2.0
# Ruff rule F841 (Pyflakes): unused variable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_f841

import rego.v1

metadata := {
	"id": "RUFF-F841",
	"name": "unused variable",
	"description": "Local variable `<value>` is assigned to but never used",
	"help_uri": "https://docs.astral.sh/ruff/rules/unused-variable/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyflakes", "f"],
	"ruff_code": "F841",
	"ruff_linter": "Pyflakes",
	"ruff_name": "unused-variable",
	"ruff_since": "v0.0.22",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
