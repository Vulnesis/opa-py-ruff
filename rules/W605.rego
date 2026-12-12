# SPDX-License-Identifier: Apache-2.0
# Ruff rule W605 (pycodestyle): invalid escape sequence
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_w605

import rego.v1

metadata := {
	"id": "RUFF-W605",
	"name": "invalid escape sequence",
	"description": "Invalid escape sequence: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-escape-sequence/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pycodestyle", "w"],
	"ruff_code": "W605",
	"ruff_linter": "pycodestyle",
	"ruff_name": "invalid-escape-sequence",
	"ruff_since": "v0.0.85",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs string-literal analysis (escapes, implicit concatenation, character
# tables) beyond a line pattern.
# Run ruff itself for this check.
findings := set()
