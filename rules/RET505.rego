# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET505 (flake8-return): superfluous else return
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret505

import rego.v1

metadata := {
	"id": "RUFF-RET505",
	"name": "superfluous else return",
	"description": "Unnecessary `<value>` after `return` statement",
	"help_uri": "https://docs.astral.sh/ruff/rules/superfluous-else-return/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-return", "ret"],
	"ruff_code": "RET505",
	"ruff_linter": "flake8-return",
	"ruff_name": "superfluous-else-return",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
