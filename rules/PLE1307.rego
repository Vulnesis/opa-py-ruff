# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1307 (Pylint): bad string format type
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1307

import rego.v1

metadata := {
	"id": "RUFF-PLE1307",
	"name": "bad string format type",
	"description": "Format type does not match argument type",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-string-format-type/",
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
	"ruff_code": "PLE1307",
	"ruff_linter": "Pylint",
	"ruff_name": "bad-string-format-type",
	"ruff_since": "v0.0.245",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
