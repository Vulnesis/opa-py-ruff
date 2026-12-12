# SPDX-License-Identifier: Apache-2.0
# Ruff rule RET508 (flake8-return): superfluous else break
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ret508

import rego.v1

metadata := {
	"id": "RUFF-RET508",
	"name": "superfluous else break",
	"description": "Unnecessary `<value>` after `break` statement",
	"help_uri": "https://docs.astral.sh/ruff/rules/superfluous-else-break/",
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
	"ruff_code": "RET508",
	"ruff_linter": "flake8-return",
	"ruff_name": "superfluous-else-break",
	"ruff_since": "v0.0.154",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
