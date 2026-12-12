# SPDX-License-Identifier: Apache-2.0
# Ruff rule DJ012 (flake8-django): django unordered body content in model
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_dj012

import rego.v1

metadata := {
	"id": "RUFF-DJ012",
	"name": "django unordered body content in model",
	"description": "Order of model's inner classes, methods, and fields does not follow the Django Style Guide: <value> should come before <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/django-unordered-body-content-in-model/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-django", "dj"],
	"ruff_code": "DJ012",
	"ruff_linter": "flake8-django",
	"ruff_name": "django-unordered-body-content-in-model",
	"ruff_since": "v0.0.258",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
