# SPDX-License-Identifier: Apache-2.0
# Ruff rule YTT201 (flake8-2020): sys version info0 eq3
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ytt201

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-YTT201",
	"name": "sys version info0 eq3",
	"description": "`sys.version_info[0] == 3` referenced (python4), use `>=`",
	"help_uri": "https://docs.astral.sh/ruff/rules/sys-version-info0-eq3/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-2020", "ytt"],
	"ruff_code": "YTT201",
	"ruff_linter": "flake8-2020",
	"ruff_name": "sys-version-info0-eq3",
	"ruff_since": "v0.0.113",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)sys\.version_info\[0\]\s*[=!]=\s*3`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`sys\.version_info\[0\]\s*[=!]=\s*3`, line)
	not i in masked
	regex.match(`sys\.version_info\[0\]\s*[=!]=\s*3`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "sys.version_info[0] == 3 is always True",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
