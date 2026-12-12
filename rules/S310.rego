# SPDX-License-Identifier: Apache-2.0
# Ruff rule S310 (flake8-bandit): suspicious url open usage
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s310

import rego.v1

metadata := {
	"id": "RUFF-S310",
	"name": "suspicious url open usage",
	"description": "Audit URL open for permitted schemes. Allowing use of `file:` or custom schemes is often unexpected.",
	"help_uri": "https://docs.astral.sh/ruff/rules/suspicious-url-open-usage/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [611],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S310",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "suspicious-url-open-usage",
	"ruff_since": "v0.0.258",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
