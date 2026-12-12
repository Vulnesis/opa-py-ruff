# SPDX-License-Identifier: Apache-2.0
# Ruff rule ASYNC115 (flake8-async): async zero sleep
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_async115

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ASYNC115",
	"name": "async zero sleep",
	"description": "Use `<value>.lowlevel.checkpoint()` instead of `<value>.sleep(0)`",
	"help_uri": "https://docs.astral.sh/ruff/rules/async-zero-sleep/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-async", "async"],
	"ruff_code": "ASYNC115",
	"ruff_linter": "flake8-async",
	"ruff_name": "async-zero-sleep",
	"ruff_since": "0.5.0",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)asyncio\.sleep\s*\(\s*0\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`asyncio\.sleep\s*\(\s*0\s*\)`, line)
	not i in masked
	regex.match(`asyncio\.sleep\s*\(\s*0\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "asyncio.sleep(0) is a no-op",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
