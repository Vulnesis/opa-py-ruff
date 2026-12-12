# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET502 (flake8-return): implicit return value
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret502

import rego.v1

metadata := {
	"id": "RUFF-RET502",
	"name": "implicit return value",
	"description": "Do not implicitly `return None` in function able to return non-`None` value",
	"help_uri": "https://docs.astral.sh/ruff/rules/implicit-return-value/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-return", "ret"],
	"ruff_code": "RET502",
	"ruff_linter": "flake8-return",
	"ruff_name": "implicit-return-value",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
