# SPDX-License-Identifier: Apache-2.0
# Ruff rule E722 (pycodestyle): bare except
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_e722

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-E722",
	"name": "bare except",
	"description": "Do not use bare `except`",
	"help_uri": "https://docs.astral.sh/ruff/rules/bare-except/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pycodestyle", "e"],
	"ruff_code": "E722",
	"ruff_linter": "pycodestyle",
	"ruff_name": "bare-except",
	"ruff_since": "v0.0.36",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# A bare except whose handler re-raises with a bare `raise` is allowed, as in
# ruff. The handler body is the lines indented deeper than the except.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*except\s*:`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*except\s*:`, line)
	not i in masked
	regex.match(`^\s*except\s*:`, helpers.code(line))
	n := helpers.indent_width(line)
	ends := [k |
		some k in numbers.range(i + 1, min([i + 300, count(lines) - 1]))
		k > i
		not k in masked
		helpers.is_code_line(lines[k])
		helpers.indent_width(lines[k]) <= n
	]
	body := array.slice(lines, i, min(array.concat(ends, [count(lines)])))
	not _handled(body)
	finding := {
		"rule_id": metadata.id,
		"message": "Do not use bare `except`",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

_handled(body) if {
	some l in body
	regex.match(`(^|:)\s*raise\s*$`, helpers.code(l))
}
