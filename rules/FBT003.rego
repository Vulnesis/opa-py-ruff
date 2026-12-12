# SPDX-License-Identifier: Apache-2.0
# Ruff rule FBT003 (flake8-boolean-trap): boolean positional value in call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fbt003

import rego.v1

metadata := {
	"id": "RUFF-FBT003",
	"name": "boolean positional value in call",
	"description": "Boolean positional value in function call",
	"help_uri": "https://docs.astral.sh/ruff/rules/boolean-positional-value-in-call/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-boolean-trap", "fbt"],
	"ruff_code": "FBT003",
	"ruff_linter": "flake8-boolean-trap",
	"ruff_name": "boolean-positional-value-in-call",
	"ruff_since": "v0.0.127",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
