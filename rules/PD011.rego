# SPDX-License-Identifier: Apache-2.0
# Ruff rule PD011 (pandas-vet): pandas use of dot values
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pd011

import rego.v1

metadata := {
	"id": "RUFF-PD011",
	"name": "pandas use of dot values",
	"description": "Use `.to_numpy()` or `.array` instead of `.values`",
	"help_uri": "https://docs.astral.sh/ruff/rules/pandas-use-of-dot-values/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pandas-vet", "pd"],
	"ruff_code": "PD011",
	"ruff_linter": "pandas-vet",
	"ruff_name": "pandas-use-of-dot-values",
	"ruff_since": "v0.0.188",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
