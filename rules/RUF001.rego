# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF001 (Ruff-specific rules): ambiguous unicode character string
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf001

import rego.v1

metadata := {
	"id": "RUFF-RUF001",
	"name": "ambiguous unicode character string",
	"description": "String contains ambiguous {}. Did you mean {}?",
	"help_uri": "https://docs.astral.sh/ruff/rules/ambiguous-unicode-character-string/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "ruff-specific-rules", "ruf"],
	"ruff_code": "RUF001",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "ambiguous-unicode-character-string",
	"ruff_since": "v0.0.102",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs string-literal analysis (escapes, implicit concatenation, character
# tables) beyond a line pattern.
# Run ruff itself for this check.
findings := set()
