# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB148 (refurb): unnecessary enumerate
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb148

import rego.v1

metadata := {
	"id": "RUFF-FURB148",
	"name": "unnecessary enumerate",
	"description": "`enumerate` value is unused, use `for x in range(len(y))` instead",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-enumerate/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB148",
	"ruff_linter": "refurb",
	"ruff_name": "unnecessary-enumerate",
	"ruff_since": "v0.0.291",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
