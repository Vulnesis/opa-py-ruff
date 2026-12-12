# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP037 (pyupgrade): quoted annotation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up037

import rego.v1

metadata := {
	"id": "RUFF-UP037",
	"name": "quoted annotation",
	"description": "Remove quotes from type annotation",
	"help_uri": "https://docs.astral.sh/ruff/rules/quoted-annotation/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up"],
	"ruff_code": "UP037",
	"ruff_linter": "pyupgrade",
	"ruff_name": "quoted-annotation",
	"ruff_since": "v0.0.242",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
