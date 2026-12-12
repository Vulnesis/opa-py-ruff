# SPDX-License-Identifier: Apache-2.0
# Ruff rule TRY401 (tryceratops): verbose log message
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_try401

import rego.v1

metadata := {
	"id": "RUFF-TRY401",
	"name": "verbose log message",
	"description": "Redundant exception object included in `logging.exception` call",
	"help_uri": "https://docs.astral.sh/ruff/rules/verbose-log-message/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "tryceratops", "try"],
	"ruff_code": "TRY401",
	"ruff_linter": "tryceratops",
	"ruff_name": "verbose-log-message",
	"ruff_since": "v0.0.250",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
