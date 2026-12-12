# SPDX-License-Identifier: Apache-2.0
# Ruff rule PTH100 (flake8-use-pathlib): os path abspath
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pth100

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PTH100",
	"name": "os path abspath",
	"description": "`os.path.abspath()` should be replaced by `Path.resolve()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/os-path-abspath/",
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
	"ruff_code": "PTH100",
	"ruff_linter": "flake8-use-pathlib",
	"ruff_name": "os-path-abspath",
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
	regex.match(`(?m)\bos\.path\.abspath\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bos\.path\.abspath\s*\(`, line)
	not i in masked
	regex.match(`\bos\.path\.abspath\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use pathlib.Path.resolve() instead of os.path.abspath()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
