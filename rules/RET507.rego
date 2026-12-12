# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET507 (flake8-return): superfluous else continue
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret507

import rego.v1

metadata := {
	"id": "RUFF-RET507",
	"name": "superfluous else continue",
	"description": "Unnecessary `<value>` after `continue` statement",
	"help_uri": "https://docs.astral.sh/ruff/rules/superfluous-else-continue/",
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
	"ruff_code": "RET507",
	"ruff_linter": "flake8-return",
	"ruff_name": "superfluous-else-continue",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
