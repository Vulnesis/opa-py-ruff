# SPDX-License-Identifier: Apache-2.0
# Ruff rule B014 (flake8-bugbear): duplicate handler exception
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b014

import rego.v1

metadata := {
	"id": "RUFF-B014",
	"name": "duplicate handler exception",
	"description": "Exception handler with duplicate exception: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/duplicate-handler-exception/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B014",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "duplicate-handler-exception",
	"ruff_since": "v0.0.67",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
