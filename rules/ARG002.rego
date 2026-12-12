# SPDX-License-Identifier: Apache-2.0
# Ruff rule ARG002 (flake8-unused-arguments): unused method argument
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_arg002

import rego.v1

metadata := {
	"id": "RUFF-ARG002",
	"name": "unused method argument",
	"description": "Unused method argument: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/unused-method-argument/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-unused-arguments", "arg"],
	"ruff_code": "ARG002",
	"ruff_linter": "flake8-unused-arguments",
	"ruff_name": "unused-method-argument",
	"ruff_since": "v0.0.168",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
