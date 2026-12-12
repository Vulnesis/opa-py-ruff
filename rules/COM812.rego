# SPDX-License-Identifier: Apache-2.0
# Ruff rule COM812 (flake8-commas): missing trailing comma
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_com812

import rego.v1

metadata := {
	"id": "RUFF-COM812",
	"name": "missing trailing comma",
	"description": "Trailing comma missing",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-trailing-comma/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-commas", "com"],
	"ruff_code": "COM812",
	"ruff_linter": "flake8-commas",
	"ruff_name": "missing-trailing-comma",
	"ruff_since": "v0.0.223",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
