# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR6301 (Pylint): no self use
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr6301

import rego.v1

metadata := {
	"id": "RUFF-PLR6301",
	"name": "no self use",
	"description": "Method `<value>` could be a function, class method, or static method",
	"help_uri": "https://docs.astral.sh/ruff/rules/no-self-use/",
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
	"ruff_code": "PLR6301",
	"ruff_linter": "Pylint",
	"ruff_name": "no-self-use",
	"ruff_since": "v0.0.286",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
