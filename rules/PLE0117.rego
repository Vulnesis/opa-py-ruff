# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0117 (Pylint): nonlocal without binding
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0117

import rego.v1

metadata := {
	"id": "RUFF-PLE0117",
	"name": "nonlocal without binding",
	"description": "Nonlocal name `<value>` found without binding",
	"help_uri": "https://docs.astral.sh/ruff/rules/nonlocal-without-binding/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "ple"],
	"ruff_code": "PLE0117",
	"ruff_linter": "Pylint",
	"ruff_name": "nonlocal-without-binding",
	"ruff_since": "v0.0.174",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
