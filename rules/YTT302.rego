# SPDX-License-Identifier: Apache-2.0
# Ruff rule YTT302 (flake8-2020): sys version cmp str10
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ytt302

import rego.v1

metadata := {
	"id": "RUFF-YTT302",
	"name": "sys version cmp str10",
	"description": "`sys.version` compared to string (python10), use `sys.version_info`",
	"help_uri": "https://docs.astral.sh/ruff/rules/sys-version-cmp-str10/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-2020", "ytt"],
	"ruff_code": "YTT302",
	"ruff_linter": "flake8-2020",
	"ruff_name": "sys-version-cmp-str10",
	"ruff_since": "v0.0.113",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
