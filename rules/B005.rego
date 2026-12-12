# SPDX-License-Identifier: Apache-2.0
# Ruff rule B005 (flake8-bugbear): strip with multi characters
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b005

import rego.v1

metadata := {
	"id": "RUFF-B005",
	"name": "strip with multi characters",
	"description": "Using `.strip()` with multi-character strings is misleading",
	"help_uri": "https://docs.astral.sh/ruff/rules/strip-with-multi-characters/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B005",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "strip-with-multi-characters",
	"ruff_since": "v0.0.106",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
