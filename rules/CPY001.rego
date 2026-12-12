# SPDX-License-Identifier: Apache-2.0
# Ruff rule CPY001 (flake8-copyright): missing copyright notice
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_cpy001

import rego.v1

metadata := {
	"id": "RUFF-CPY001",
	"name": "missing copyright notice",
	"description": "Missing copyright notice at top of file",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-copyright-notice/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-copyright", "cpy", "comments"],
	"ruff_code": "CPY001",
	"ruff_linter": "flake8-copyright",
	"ruff_name": "missing-copyright-notice",
	"ruff_since": "v0.0.273",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# ruff searches the first 4096 bytes for its default notice pattern. An
# SPDX-FileCopyrightText tag is accepted as well. Like ruff, an empty file
# is reported too.
_notice := `(?i)(Copyright\s+((\(C\)|©)\s+)?\d{4}((-|,\s)\d{4})*|SPDX-FileCopyrightText:)`

findings contains finding if {
	some path in object.keys(input.file_contents)
	_is_py(path)
	content := input.file_contents[path]
	not regex.match(_notice, substring(content, 0, 4096))
	finding := {
		"rule_id": metadata.id,
		"message": "Missing copyright notice at top of file",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": 1,
		"snippet": split(content, "\n")[0],
	}
}
