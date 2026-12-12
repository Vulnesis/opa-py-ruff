# SPDX-License-Identifier: Apache-2.0
# Ruff rule TC003 (flake8-type-checking): typing only standard library import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_tc003

import rego.v1

metadata := {
	"id": "RUFF-TC003",
	"name": "typing only standard library import",
	"description": "Move standard library import `{}` into a type-checking block",
	"help_uri": "https://docs.astral.sh/ruff/rules/typing-only-standard-library-import/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-type-checking", "tc"],
	"ruff_code": "TC003",
	"ruff_linter": "flake8-type-checking",
	"ruff_name": "typing-only-standard-library-import",
	"ruff_since": "0.8.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
