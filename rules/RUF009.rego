# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF009 (Ruff-specific rules): function call in dataclass default argument
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf009

import rego.v1

metadata := {
	"id": "RUFF-RUF009",
	"name": "function call in dataclass default argument",
	"description": "Do not perform function call `<value>` in dataclass defaults",
	"help_uri": "https://docs.astral.sh/ruff/rules/function-call-in-dataclass-default-argument/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "ruff-specific-rules", "ruf"],
	"ruff_code": "RUF009",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "function-call-in-dataclass-default-argument",
	"ruff_since": "v0.0.262",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
