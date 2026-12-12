# SPDX-License-Identifier: Apache-2.0
# Ruff rule SLOT000 (flake8-slots): no slots in str subclass
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_slot000

import rego.v1

metadata := {
	"id": "RUFF-SLOT000",
	"name": "no slots in str subclass",
	"description": "Subclasses of `str` should define `__slots__`",
	"help_uri": "https://docs.astral.sh/ruff/rules/no-slots-in-str-subclass/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-slots", "slot"],
	"ruff_code": "SLOT000",
	"ruff_linter": "flake8-slots",
	"ruff_name": "no-slots-in-str-subclass",
	"ruff_since": "v0.0.273",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
