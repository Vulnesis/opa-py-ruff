# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1507 (Pylint): invalid envvar value
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1507

import rego.v1

metadata := {
	"id": "RUFF-PLE1507",
	"name": "invalid envvar value",
	"description": "Invalid type for initial `os.getenv` argument; expected `str`",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-envvar-value/",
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
	"ruff_code": "PLE1507",
	"ruff_linter": "Pylint",
	"ruff_name": "invalid-envvar-value",
	"ruff_since": "v0.0.255",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
