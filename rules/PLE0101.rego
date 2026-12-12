# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0101 (Pylint): return in init
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0101

import rego.v1

metadata := {
	"id": "RUFF-PLE0101",
	"name": "return in init",
	"description": "Explicit return in `__init__`",
	"help_uri": "https://docs.astral.sh/ruff/rules/return-in-init/",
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
	"ruff_code": "PLE0101",
	"ruff_linter": "Pylint",
	"ruff_name": "return-in-init",
	"ruff_since": "v0.0.248",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
