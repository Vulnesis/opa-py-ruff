# SPDX-License-Identifier: Apache-2.0
# Ruff rule PT015 (flake8-pytest-style): pytest assert always false
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pt015

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PT015",
	"name": "pytest assert always false",
	"description": "Assertion always fails, replace with `pytest.fail()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/pytest-assert-always-false/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pytest-style", "pt"],
	"ruff_code": "PT015",
	"ruff_linter": "flake8-pytest-style",
	"ruff_name": "pytest-assert-always-false",
	"ruff_since": "v0.0.208",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)assert\s+False\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`assert\s+False\b`, line)
	not i in masked
	regex.match(`assert\s+False\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Assertion is always false — use pytest.fail()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
