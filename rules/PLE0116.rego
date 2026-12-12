# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0116 (Pylint): continue in finally
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0116

import rego.v1

metadata := {
	"id": "RUFF-PLE0116",
	"name": "continue in finally",
	"description": "`continue` not supported inside `finally` clause",
	"help_uri": "https://docs.astral.sh/ruff/rules/continue-in-finally/",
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
	"ruff_code": "PLE0116",
	"ruff_linter": "Pylint",
	"ruff_name": "continue-in-finally",
	"ruff_since": "v0.0.257",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
