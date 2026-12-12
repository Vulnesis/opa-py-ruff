# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET501 (flake8-return): unnecessary return none
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret501

import rego.v1

metadata := {
	"id": "RUFF-RET501",
	"name": "unnecessary return none",
	"description": "Do not explicitly `return None` in function if it is the only possible return value",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-return-none/",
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
	"ruff_code": "RET501",
	"ruff_linter": "flake8-return",
	"ruff_name": "unnecessary-return-none",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
