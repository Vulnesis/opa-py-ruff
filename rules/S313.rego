# SPDX-License-Identifier: Apache-2.0
# Ruff rule S313 (flake8-bandit): suspicious xmlc element tree usage
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s313

import rego.v1

metadata := {
	"id": "RUFF-S313",
	"name": "suspicious xmlc element tree usage",
	"description": "Using `xml` to parse untrusted data is known to be vulnerable to XML attacks; use `defusedxml` equivalents",
	"help_uri": "https://docs.astral.sh/ruff/rules/suspicious-xmlc-element-tree-usage/",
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
	"ruff_code": "S313",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "suspicious-xmlc-element-tree-usage",
	"ruff_since": "v0.0.258",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
