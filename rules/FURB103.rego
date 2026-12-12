# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB103 (refurb): write whole file
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb103

import rego.v1

metadata := {
	"id": "RUFF-FURB103",
	"name": "write whole file",
	"description": "`Path.open()` followed by `write()` can be replaced by `<value>.<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/write-whole-file/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB103",
	"ruff_linter": "refurb",
	"ruff_name": "write-whole-file",
	"ruff_since": "v0.3.6",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
