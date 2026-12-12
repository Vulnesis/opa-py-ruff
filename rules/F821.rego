# SPDX-License-Identifier: Apache-2.0
# Ruff rule F821 (Pyflakes): undefined name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_f821

import rego.v1

metadata := {
	"id": "RUFF-F821",
	"name": "undefined name",
	"description": "Undefined name `<value>`. <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/undefined-name/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyflakes", "f"],
	"ruff_code": "F821",
	"ruff_linter": "Pyflakes",
	"ruff_name": "undefined-name",
	"ruff_since": "v0.0.20",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
