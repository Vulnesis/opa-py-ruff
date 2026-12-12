# SPDX-License-Identifier: Apache-2.0
# Ruff rule B009 (flake8-bugbear): get attr with constant
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b009

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B009",
	"name": "get attr with constant",
	"description": "Do not call `getattr` with a constant attribute value. It is not any safer than normal property access.",
	"help_uri": "https://docs.astral.sh/ruff/rules/get-attr-with-constant/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B009",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "get-attr-with-constant",
	"ruff_since": "v0.0.110",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bgetattr\s*\([^,()]+,\s*["'][A-Za-z_]\w*["']\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bgetattr\s*\([^,()]+,\s*["'][A-Za-z_]\w*["']\s*\)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Do not call getattr with a constant attribute value",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
