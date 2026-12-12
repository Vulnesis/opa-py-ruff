# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1206 (Pylint): logging too few args
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1206

import rego.v1

metadata := {
	"id": "RUFF-PLE1206",
	"name": "logging too few args",
	"description": "Not enough arguments for `logging` format string",
	"help_uri": "https://docs.astral.sh/ruff/rules/logging-too-few-args/",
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
	"ruff_code": "PLE1206",
	"ruff_linter": "Pylint",
	"ruff_name": "logging-too-few-args",
	"ruff_since": "v0.0.252",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
