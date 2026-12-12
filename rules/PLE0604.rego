# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0604 (Pylint): invalid all object
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0604

import rego.v1

metadata := {
	"id": "RUFF-PLE0604",
	"name": "invalid all object",
	"description": "Invalid object in `__all__`, must contain only strings",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-all-object/",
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
	"ruff_code": "PLE0604",
	"ruff_linter": "Pylint",
	"ruff_name": "invalid-all-object",
	"ruff_since": "v0.0.237",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
