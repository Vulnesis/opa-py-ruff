# SPDX-License-Identifier: Apache-2.0
# Ruff rule PT011 (flake8-pytest-style): pytest raises too broad
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pt011

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PT011",
	"name": "pytest raises too broad",
	"description": "`pytest.raises(<value>)` is too broad, set the `match` parameter or use a more specific exception",
	"help_uri": "https://docs.astral.sh/ruff/rules/pytest-raises-too-broad/",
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
	"ruff_code": "PT011",
	"ruff_linter": "flake8-pytest-style",
	"ruff_name": "pytest-raises-too-broad",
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
	regex.match(`(?m)\bpytest\.raises\s*\(\s*(BaseException|Exception|ValueError|OSError|IOError|EnvironmentError|socket\.error)\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bpytest\.raises\s*\(\s*(BaseException|Exception|ValueError|OSError|IOError|EnvironmentError|socket\.error)\s*\)`, line)
	not i in masked
	regex.match(`\bpytest\.raises\s*\(\s*(BaseException|Exception|ValueError|OSError|IOError|EnvironmentError|socket\.error)\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "pytest.raises(Exception) is too broad",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
