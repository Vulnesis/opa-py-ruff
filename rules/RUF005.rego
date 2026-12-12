# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF005 (Ruff-specific rules): collection literal concatenation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf005

import rego.v1

metadata := {
	"id": "RUFF-RUF005",
	"name": "collection literal concatenation",
	"description": "Consider `<value>` instead of concatenation",
	"help_uri": "https://docs.astral.sh/ruff/rules/collection-literal-concatenation/",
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
	"ruff_code": "RUF005",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "collection-literal-concatenation",
	"ruff_since": "v0.0.227",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
