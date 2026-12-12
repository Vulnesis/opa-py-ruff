# SPDX-License-Identifier: Apache-2.0
# Ruff rule F401 (Pyflakes): unused import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_f401

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-F401",
	"name": "unused import",
	"description": "`<value>` imported but unused; consider using `importlib.util.find_spec` to test for availability",
	"help_uri": "https://docs.astral.sh/ruff/rules/unused-import/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyflakes", "f"],
	"ruff_code": "F401",
	"ruff_linter": "Pyflakes",
	"ruff_name": "unused-import",
	"ruff_since": "v0.0.18",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# An import is reported only when the name it binds appears nowhere else in
# the file: not in code, strings (string annotations, __all__) or comments.
# That misses imports whose name is mentioned but never used, and never
# reports one that ruff would keep.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(import|from)\s`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*(import|from)\s`, line)
	not i in masked
	some it in _items(helpers.code(line))
	it.alias != it.name
	word := sprintf(`\b%s\b`, [it.binds])
	on_line := count(regex.find_n(word, line, -1))
	count(regex.find_n(word, content, on_line + 1)) == on_line
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("`%s` imported but unused", [_label(it)]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# Single-line import statements, read from the code view of each line. Each
# item carries the imported name, its alias ("" when there is none) and the
# name it binds. Multi-line imports are skipped.
_items(line) := array.concat(_import_items(line), _from_items(line))

_import_items(line) := [it |
	m := regex.find_all_string_submatch_n(`^\s*import\s+([\w.]+(\s+as\s+\w+)?(\s*,\s*[\w.]+(\s+as\s+\w+)?)*)\s*$`, line, 1)
	count(m) == 1
	some part in split(m[0][1], ",")
	pm := regex.find_all_string_submatch_n(`^\s*([\w.]+)(\s+as\s+(\w+))?\s*$`, part, 1)
	parts := split(pm[0][1], ".")
	it := {"kind": "import", "module": pm[0][1], "name": parts[count(parts) - 1], "alias": pm[0][3], "binds": _binds(pm[0][3], parts[0])}
]

_from_items(line) := [it |
	m := regex.find_all_string_submatch_n(`^\s*from\s+([\w.]+)\s+import\s+\(?\s*(\w+(\s+as\s+\w+)?(\s*,\s*\w+(\s+as\s+\w+)?)*)\s*,?\s*\)?\s*$`, line, 1)
	count(m) == 1
	m[0][1] != "__future__"
	some part in split(m[0][2], ",")
	pm := regex.find_all_string_submatch_n(`^\s*(\w+)(\s+as\s+(\w+))?\s*$`, part, 1)
	it := {"kind": "from", "module": m[0][1], "name": pm[0][1], "alias": pm[0][3], "binds": _binds(pm[0][3], pm[0][1])}
]

_binds(alias, name) := alias if alias != ""

_binds(alias, name) := name if alias == ""

_label(it) := it.module if it.kind == "import"

_label(it) := concat(".", [it.module, it.name]) if it.kind == "from"
