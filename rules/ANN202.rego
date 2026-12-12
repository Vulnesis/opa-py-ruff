# SPDX-License-Identifier: Apache-2.0
# Ruff rule ANN202 (flake8-annotations): missing return type private function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ann202

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ANN202",
	"name": "missing return type private function",
	"description": "Missing return type annotation for private function `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-return-type-private-function/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-annotations", "ann"],
	"ruff_code": "ANN202",
	"ruff_linter": "flake8-annotations",
	"ruff_name": "missing-return-type-private-function",
	"ruff_since": "v0.0.105",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Signatures and their enclosing class come from helpers.defs, which reads
# them from text. Where the scope matters only module-level functions and
# methods directly in a module-level class are classified; other defs are
# skipped rather than guessed.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^[ \t]*(async[ \t]+)?def[ \t]`, content)
	lines := split(content, "\n")
	some d in helpers.defs(path, lines)
	not d.arrow
	not d.static
	not d.classmethod
	_shape(d)
	not _method_dunder(d)
	_private(d, path)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Missing return type annotation for private function `%s`", [d.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": d.line + 1,
		"snippet": d.text,
	}
}

_shape(d) if d.top

_shape(d) if d.class != ""

_method_dunder(d) if {
	d.class != ""
	helpers.dunder(d.name)
}

_private(d, _) if startswith(d.name, "_")

_private(d, _) if {
	d.class != ""
	startswith(d.class, "_")
}

_private(d, _) if {
	d.class != ""
	d.setter
}

_private(_, path) if helpers.private_stem(path)
