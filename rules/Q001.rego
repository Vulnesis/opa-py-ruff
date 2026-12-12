# SPDX-License-Identifier: Apache-2.0
# Ruff rule Q001 (flake8-quotes): bad quotes multiline string
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_q001

import rego.v1

metadata := {
	"id": "RUFF-Q001",
	"name": "bad quotes multiline string",
	"description": "Single quote multiline found but double quotes preferred",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-quotes-multiline-string/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-quotes", "q"],
	"ruff_code": "Q001",
	"ruff_linter": "flake8-quotes",
	"ruff_name": "bad-quotes-multiline-string",
	"ruff_since": "v0.0.88",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs string-literal analysis (escapes, implicit concatenation, character
# tables) beyond a line pattern.
# Run ruff itself for this check.
findings := set()
