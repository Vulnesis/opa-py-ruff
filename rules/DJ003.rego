# SPDX-License-Identifier: Apache-2.0
# Ruff rule DJ003 (flake8-django): django locals in render function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_dj003

import rego.v1

metadata := {
	"id": "RUFF-DJ003",
	"name": "django locals in render function",
	"description": "Avoid passing `locals()` as context to a `render` function",
	"help_uri": "https://docs.astral.sh/ruff/rules/django-locals-in-render-function/",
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
	"ruff_code": "DJ003",
	"ruff_linter": "flake8-django",
	"ruff_name": "django-locals-in-render-function",
	"ruff_since": "v0.0.253",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
