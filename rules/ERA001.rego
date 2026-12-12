# SPDX-License-Identifier: Apache-2.0
# Ruff rule ERA001 (eradicate): commented out code
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_era001

import rego.v1

metadata := {
	"id": "RUFF-ERA001",
	"name": "commented out code",
	"description": "Found commented-out code",
	"help_uri": "https://docs.astral.sh/ruff/rules/commented-out-code/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "eradicate", "era"],
	"ruff_code": "ERA001",
	"ruff_linter": "eradicate",
	"ruff_name": "commented-out-code",
	"ruff_since": "v0.0.145",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs string-literal analysis (escapes, implicit concatenation, character
# tables) beyond a line pattern.
# Run ruff itself for this check.
findings := set()
