# SPDX-License-Identifier: Apache-2.0
# Ruff rule S504 (flake8-bandit): ssl with no version
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s504

import rego.v1

metadata := {
	"id": "RUFF-S504",
	"name": "ssl with no version",
	"description": "`ssl.wrap_socket` called without an `ssl_version``",
	"help_uri": "https://docs.astral.sh/ruff/rules/ssl-with-no-version/",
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
	"ruff_code": "S504",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "ssl-with-no-version",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
