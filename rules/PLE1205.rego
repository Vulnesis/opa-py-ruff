# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1205 (Pylint): logging too many args
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1205

import rego.v1

metadata := {
	"id": "RUFF-PLE1205",
	"name": "logging too many args",
	"description": "Too many arguments for `logging` format string",
	"help_uri": "https://docs.astral.sh/ruff/rules/logging-too-many-args/",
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
	"ruff_code": "PLE1205",
	"ruff_linter": "Pylint",
	"ruff_name": "logging-too-many-args",
	"ruff_since": "v0.0.252",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
