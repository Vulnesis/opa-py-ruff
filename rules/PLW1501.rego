# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW1501 (Pylint): bad open mode
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw1501

import rego.v1

metadata := {
	"id": "RUFF-PLW1501",
	"name": "bad open mode",
	"description": "`<value>` is not a valid mode for `open`",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-open-mode/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW1501",
	"ruff_linter": "Pylint",
	"ruff_name": "bad-open-mode",
	"ruff_since": "0.5.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
