# SPDX-License-Identifier: Apache-2.0
# Ruff rule ANN201 (flake8-annotations): missing return type undocumented public function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ann201

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ANN201",
	"name": "missing return type undocumented public function",
	"description": "Missing return type annotation for public function `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-return-type-undocumented-public-function/",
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
	"ruff_code": "ANN201",
	"ruff_linter": "flake8-annotations",
	"ruff_name": "missing-return-type-undocumented-public-function",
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
	not d.setter
	_public_shape(d)
	not startswith(d.name, "_")
	not helpers.private_module(path)
	_exported(d, content)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Missing return type annotation for public function `%s`", [d.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": d.line + 1,
		"snippet": d.text,
	}
}

_public_shape(d) if d.top

_public_shape(d) if {
	d.class != ""
	not startswith(d.class, "_")
}

# A module that defines __all__ makes every module-level name it does not
# list private. The listed names are string literals, so a name counts as
# exported when the file quotes it somewhere.
_owner(d) := d.name if d.top

_owner(d) := d.class if d.class != ""

_exported(d, content) if not regex.match(`(?m)^__all__\s*(:[^=]*)?[+]?=`, content)

_exported(d, content) if {
	regex.match(`(?m)^__all__\s*(:[^=]*)?[+]?=`, content)
	regex.match(sprintf(`["']%s["']`, [_owner(d)]), content)
}
