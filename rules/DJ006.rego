# SPDX-License-Identifier: Apache-2.0
# Ruff rule DJ006 (flake8-django): django exclude with model form
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_dj006

import rego.v1

metadata := {
	"id": "RUFF-DJ006",
	"name": "django exclude with model form",
	"description": "Do not use `exclude` with `ModelForm`, use `fields` instead",
	"help_uri": "https://docs.astral.sh/ruff/rules/django-exclude-with-model-form/",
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
	"ruff_code": "DJ006",
	"ruff_linter": "flake8-django",
	"ruff_name": "django-exclude-with-model-form",
	"ruff_since": "v0.0.253",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs the structure of the enclosing block, loop, try statement or
# function body.
# Run ruff itself for this check.
findings := set()
