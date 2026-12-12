# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0131 (Pylint): named expr without context
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0131

import rego.v1

metadata := {
	"id": "RUFF-PLW0131",
	"name": "named expr without context",
	"description": "Named expression used without context",
	"help_uri": "https://docs.astral.sh/ruff/rules/named-expr-without-context/",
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
	"ruff_code": "PLW0131",
	"ruff_linter": "Pylint",
	"ruff_name": "named-expr-without-context",
	"ruff_since": "v0.0.270",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
