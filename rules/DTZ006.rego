# SPDX-License-Identifier: Apache-2.0
# Ruff rule DTZ006 (flake8-datetimez): call datetime fromtimestamp
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_dtz006

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-DTZ006",
	"name": "call datetime fromtimestamp",
	"description": "`datetime.datetime.fromtimestamp()` called without a `tz` argument",
	"help_uri": "https://docs.astral.sh/ruff/rules/call-datetime-fromtimestamp/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-datetimez", "dtz"],
	"ruff_code": "DTZ006",
	"ruff_linter": "flake8-datetimez",
	"ruff_name": "call-datetime-fromtimestamp",
	"ruff_since": "v0.0.188",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bdatetime\.fromtimestamp\s*\([^,()]*(\([^()]*\))?[^,()]*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bdatetime\.fromtimestamp\s*\([^,()]*(\([^()]*\))?[^,()]*\)`, line)
	not i in masked
	regex.match(`\bdatetime\.fromtimestamp\s*\([^,()]*(\([^()]*\))?[^,()]*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "datetime.fromtimestamp() without tz argument",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
