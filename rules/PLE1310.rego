# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1310 (Pylint): bad str strip call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1310

import rego.v1

metadata := {
	"id": "RUFF-PLE1310",
	"name": "bad str strip call",
	"description": "String `<value>` call contains duplicate characters (did you mean `<value>`?)",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-str-strip-call/",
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
	"ruff_code": "PLE1310",
	"ruff_linter": "Pylint",
	"ruff_name": "bad-str-strip-call",
	"ruff_since": "v0.0.242",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
