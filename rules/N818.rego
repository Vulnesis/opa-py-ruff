# SPDX-License-Identifier: Apache-2.0
# Ruff rule N818 (pep8-naming): error suffix on exception name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n818

import rego.v1

metadata := {
	"id": "RUFF-N818",
	"name": "error suffix on exception name",
	"description": "Exception name `<value>` should be named with an Error suffix",
	"help_uri": "https://docs.astral.sh/ruff/rules/error-suffix-on-exception-name/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N818",
	"ruff_linter": "pep8-naming",
	"ruff_name": "error-suffix-on-exception-name",
	"ruff_since": "v0.0.89",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
