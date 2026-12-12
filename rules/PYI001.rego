# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI001 (flake8-pyi): unprefixed type param
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi001

import rego.v1

metadata := {
	"id": "RUFF-PYI001",
	"name": "unprefixed type param",
	"description": "Name of private `<value>` must start with `_`",
	"help_uri": "https://docs.astral.sh/ruff/rules/unprefixed-type-param/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pyi", "pyi"],
	"ruff_code": "PYI001",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "unprefixed-type-param",
	"ruff_since": "v0.0.245",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
