# SPDX-License-Identifier: Apache-2.0
# Ruff rule TID251 (flake8-tidy-imports): banned api
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_tid251

import rego.v1

metadata := {
	"id": "RUFF-TID251",
	"name": "banned api",
	"description": "`<value>` is banned: <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/banned-api/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-tidy-imports", "tid"],
	"ruff_code": "TID251",
	"ruff_linter": "flake8-tidy-imports",
	"ruff_name": "banned-api",
	"ruff_since": "v0.0.201",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Only fires with project settings ruff reads from its config; with ruff's
# defaults it reports nothing.
# Run ruff itself for this check.
findings := set()
