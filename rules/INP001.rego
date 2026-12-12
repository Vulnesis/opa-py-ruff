# SPDX-License-Identifier: Apache-2.0
# Ruff rule INP001 (flake8-no-pep420): implicit namespace package
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_inp001

import rego.v1

metadata := {
	"id": "RUFF-INP001",
	"name": "implicit namespace package",
	"description": "File `<value>` is part of an implicit namespace package. Add an `__init__.py`.",
	"help_uri": "https://docs.astral.sh/ruff/rules/implicit-namespace-package/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-no-pep420", "inp", "comments"],
	"ruff_code": "INP001",
	"ruff_linter": "flake8-no-pep420",
	"ruff_name": "implicit-namespace-package",
	"ruff_since": "v0.0.225",
	"ruff_fix": "None",
}

# One finding per file, on line 1, when the file's directory has no
# __init__.py. Following ruff, files are exempt when they sit directly in a
# project root (the scan root or a directory holding a Python project
# indicator such as pyproject.toml) or in that root's src/ directory, when
# they start with a shebang, or when they carry a PEP 723 `# /// script` block.

_dir(path) := d if {
	parts := split(path, "/")
	count(parts) > 1
	d := concat("/", array.slice(parts, 0, count(parts) - 1))
}

_dir(path) := "." if not contains(path, "/")

_roots contains "."

_roots contains d if some d in object.get(input, ["dirs_by_language", "python"], [])

_exempt_dir(d) if d in _roots

_exempt_dir(d) if d == "src"

_exempt_dir(d) if {
	some r in _roots
	r != "."
	d == concat("/", [r, "src"])
}

_has_init(d) if object.get(input.file_set, concat("/", [d, "__init__.py"]), false)

_has_init(d) if object.get(input.file_set, concat("/", [d, "__init__.pyi"]), false)

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".py")
	d := _dir(path)
	not _exempt_dir(d)
	not _has_init(d)
	content := input.file_contents[path]
	not startswith(content, "#!")
	not regex.match(`(?m)^# /// script\s*$`, content)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("File `%s` is part of an implicit namespace package. Add an `__init__.py`.", [path]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": 1,
		"snippet": split(content, "\n")[0],
	}
}
