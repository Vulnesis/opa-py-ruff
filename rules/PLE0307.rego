# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0307 (Pylint): invalid str return type
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0307

import rego.v1

metadata := {
	"id": "RUFF-PLE0307",
	"name": "invalid str return type",
	"description": "`__str__` does not return `str`",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-str-return-type/",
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
	"ruff_code": "PLE0307",
	"ruff_linter": "Pylint",
	"ruff_name": "invalid-str-return-type",
	"ruff_since": "v0.0.271",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
