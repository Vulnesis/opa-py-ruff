# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1300 (Pylint): bad string format character
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1300

import rego.v1

metadata := {
	"id": "RUFF-PLE1300",
	"name": "bad string format character",
	"description": "Unsupported format character '<value>'",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-string-format-character/",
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
	"ruff_code": "PLE1300",
	"ruff_linter": "Pylint",
	"ruff_name": "bad-string-format-character",
	"ruff_since": "v0.0.283",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
