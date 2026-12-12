# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE1142 (Pylint): await outside async
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple1142

import rego.v1

metadata := {
	"id": "RUFF-PLE1142",
	"name": "await outside async",
	"description": "`await` should be used within an async function",
	"help_uri": "https://docs.astral.sh/ruff/rules/await-outside-async/",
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
	"ruff_code": "PLE1142",
	"ruff_linter": "Pylint",
	"ruff_name": "await-outside-async",
	"ruff_since": "v0.0.150",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
