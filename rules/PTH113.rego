# SPDX-License-Identifier: Apache-2.0
# Ruff rule PTH113 (flake8-use-pathlib): os path isfile
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pth113

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PTH113",
	"name": "os path isfile",
	"description": "`os.path.isfile()` should be replaced by `Path.is_file()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/os-path-isfile/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-use-pathlib", "pth"],
	"ruff_code": "PTH113",
	"ruff_linter": "flake8-use-pathlib",
	"ruff_name": "os-path-isfile",
	"ruff_since": "v0.0.231",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bos\.path\.isfile\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bos\.path\.isfile\s*\(`, line)
	not i in masked
	regex.match(`\bos\.path\.isfile\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use pathlib.Path.is_file() instead of os.path.isfile()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
