# SPDX-License-Identifier: Apache-2.0
# Ruff rule PERF101 (Perflint): unnecessary list cast
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_perf101

import rego.v1

metadata := {
	"id": "RUFF-PERF101",
	"name": "unnecessary list cast",
	"description": "Do not cast an iterable to `list` before iterating over it",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-list-cast/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "perflint", "perf"],
	"ruff_code": "PERF101",
	"ruff_linter": "Perflint",
	"ruff_name": "unnecessary-list-cast",
	"ruff_since": "v0.0.276",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
