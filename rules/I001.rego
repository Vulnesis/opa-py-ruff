# SPDX-License-Identifier: Apache-2.0
# Ruff rule I001 (isort): unsorted imports
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_i001

import rego.v1

metadata := {
	"id": "RUFF-I001",
	"name": "unsorted imports",
	"description": "Import block is un-sorted or un-formatted",
	"help_uri": "https://docs.astral.sh/ruff/rules/unsorted-imports/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "isort", "i"],
	"ruff_code": "I001",
	"ruff_linter": "isort",
	"ruff_name": "unsorted-imports",
	"ruff_since": "v0.0.110",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
