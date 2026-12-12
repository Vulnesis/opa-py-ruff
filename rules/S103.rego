# SPDX-License-Identifier: Apache-2.0
# Ruff rule S103 (flake8-bandit): bad file permissions
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s103

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S103",
	"name": "bad file permissions",
	"description": "`os.chmod` setting a permissive mask `<value>` on file or directory",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-file-permissions/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S103",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "bad-file-permissions",
	"ruff_since": "v0.0.211",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bos\.chmod\s*\([^,]+,\s*0o[0-7]*([1357][0-7]|[0-7][2367])\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bos\.chmod\s*\([^,]+,\s*0o[0-7]*([1357][0-7]|[0-7][2367])\s*\)`, line)
	not i in masked
	regex.match(`\bos\.chmod\s*\([^,]+,\s*0o[0-7]*([1357][0-7]|[0-7][2367])\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Permissive file permissions set",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
