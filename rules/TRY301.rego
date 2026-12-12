# SPDX-License-Identifier: Apache-2.0
# Ruff rule TRY301 (tryceratops): raise within try
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_try301

import rego.v1

metadata := {
	"id": "RUFF-TRY301",
	"name": "raise within try",
	"description": "Abstract `raise` to an inner function",
	"help_uri": "https://docs.astral.sh/ruff/rules/raise-within-try/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "tryceratops", "try"],
	"ruff_code": "TRY301",
	"ruff_linter": "tryceratops",
	"ruff_name": "raise-within-try",
	"ruff_since": "v0.0.233",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
