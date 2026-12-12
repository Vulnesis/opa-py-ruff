# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB180 (refurb): meta class abc meta
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb180

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FURB180",
	"name": "meta class abc meta",
	"description": "Use of `metaclass=abc.ABCMeta` to define abstract base class",
	"help_uri": "https://docs.astral.sh/ruff/rules/meta-class-abc-meta/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB180",
	"ruff_linter": "refurb",
	"ruff_name": "meta-class-abc-meta",
	"ruff_since": "v0.2.0",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*class\s+\w+\s*\([^)]*\bmetaclass\s*=\s*(abc\.)?ABCMeta\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*class\s+\w+\s*\([^)]*\bmetaclass\s*=\s*(abc\.)?ABCMeta\b`, line)
	not i in masked
	regex.match(`^\s*class\s+\w+\s*\([^)]*\bmetaclass\s*=\s*(abc\.)?ABCMeta\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Inherit from object is unnecessary in Python 3",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
