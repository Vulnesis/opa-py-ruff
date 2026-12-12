# SPDX-License-Identifier: Apache-2.0
# Ruff rule S609 (flake8-bandit): unix command wildcard injection
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s609

import rego.v1

metadata := {
	"id": "RUFF-S609",
	"name": "unix command wildcard injection",
	"description": "Possible wildcard injection in call due to `*` usage",
	"help_uri": "https://docs.astral.sh/ruff/rules/unix-command-wildcard-injection/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [78],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S609",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "unix-command-wildcard-injection",
	"ruff_since": "v0.0.271",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
