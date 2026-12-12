# SPDX-License-Identifier: Apache-2.0
# Ruff rule BLE001 (flake8-blind-except): blind except
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ble001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-BLE001",
	"name": "blind except",
	"description": "Do not catch blind exception: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/blind-except/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-blind-except", "ble"],
	"ruff_code": "BLE001",
	"ruff_linter": "flake8-blind-except",
	"ruff_name": "blind-except",
	"ruff_since": "v0.0.127",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# `except Exception` or `except BaseException`, unless the handler re-raises
# or logs the exception (`.exception(...)` or `exc_info=`), which ruff
# allows. The handler body is the lines indented deeper than the except.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*except\s*\(?\s*(BaseException|Exception)\s*(\)|,|:|as\b)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*except\s*\(?\s*(BaseException|Exception)\s*(\)|,|:|as\b)`, line)
	not i in masked
	regex.match(`^\s*except\s*\(?\s*(BaseException|Exception)\s*(\)|,|:|as\b)`, helpers.code(line))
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
		"message": "Do not catch blind exception: `Exception`",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

_handled(body) if {
	some l in body
	regex.match(`(^|:)\s*raise\b|\.exception\s*\(|\bexc_info\s*=`, helpers.code(l))
}
