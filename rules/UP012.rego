# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP012 (pyupgrade): unnecessary encode utf8
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up012

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-UP012",
	"name": "unnecessary encode utf8",
	"description": "Unnecessary call to `encode` as UTF-8",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-encode-utf8/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up"],
	"ruff_code": "UP012",
	"ruff_linter": "pyupgrade",
	"ruff_name": "unnecessary-encode-utf8",
	"ruff_since": "v0.0.155",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[^\w"'])("[ !#-\[\]-~]*"|'[ -&(-\[\]-~]*')\.encode\s*\(\s*(["'](utf-?8|UTF-?8)["']|encoding\s*=\s*["'](utf-?8|UTF-?8)["'])?\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[^\w"'])("[ !#-\[\]-~]*"|'[ -&(-\[\]-~]*')\.encode\s*\(\s*(["'](utf-?8|UTF-?8)["']|encoding\s*=\s*["'](utf-?8|UTF-?8)["'])?\s*\)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Unnecessary call to encode() for UTF-8",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
