# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW1514 (Pylint): unspecified encoding
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw1514

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW1514",
	"name": "unspecified encoding",
	"description": "`<value>` in text mode without explicit `encoding` argument",
	"help_uri": "https://docs.astral.sh/ruff/rules/unspecified-encoding/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW1514",
	"ruff_linter": "Pylint",
	"ruff_name": "unspecified-encoding",
	"ruff_since": "v0.1.1",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[^\w.])open\s*\(([^()]|\([^()]*\))*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[^\w.])open\s*\(([^()]|\([^()]*\))*\)`, line)
	not i in masked
	helpers.not_comment(line)
	not regex.match(`\bencoding\s*=`, line)
	not regex.match(`["'][rwxat+]*b[rwxat+]*["']`, line)
	not regex.match(`^\s*(async\s+)?def\s`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "open() without explicit encoding",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
