# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR1711 (Pylint): useless return
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr1711

import rego.v1

metadata := {
	"id": "RUFF-PLR1711",
	"name": "useless return",
	"description": "Useless `return` statement at end of function",
	"help_uri": "https://docs.astral.sh/ruff/rules/useless-return/",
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
	"ruff_code": "PLR1711",
	"ruff_linter": "Pylint",
	"ruff_name": "useless-return",
	"ruff_since": "v0.0.257",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
