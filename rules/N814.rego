# SPDX-License-Identifier: Apache-2.0
# Ruff rule N814 (pep8-naming): camelcase imported as constant
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n814

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-N814",
	"name": "camelcase imported as constant",
	"description": "Camelcase `<value>` imported as constant `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/camelcase-imported-as-constant/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N814",
	"ruff_linter": "pep8-naming",
	"ruff_name": "camelcase-imported-as-constant",
	"ruff_since": "v0.0.82",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Import aliases are classified by case the way pep8-naming does: lowercase,
# CONSTANT (upper case with a letter) and CamelCase (anything else that
# starts upper case). For `import a.b as X` the imported name is `b`.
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
	it.alias != ""
	it.kind == "from"
	_camel(it.name)
	_constant(it.alias)
	it.alias != _acronym(it.name)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Camelcase `%s` imported as constant `%s`", [it.name, it.alias]),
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

_lower(n) if lower(n) == n

_constant(n) if {
	upper(n) == n
	regex.match(`[A-Z]`, n)
}

_camel(n) if {
	not _lower(n)
	not _constant(n)
	regex.match(`^_*[A-Z]`, n)
}

_acronym(n) := concat("", regex.find_n(`[A-Z]`, n, -1))
