# SPDX-License-Identifier: Apache-2.0
# Ruff rule S503 (flake8-bandit): ssl with bad defaults
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s503

import rego.v1

metadata := {
	"id": "RUFF-S503",
	"name": "ssl with bad defaults",
	"description": "Argument default set to insecure SSL protocol: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/ssl-with-bad-defaults/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [326],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S503",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "ssl-with-bad-defaults",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
