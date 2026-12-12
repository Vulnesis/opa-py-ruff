# SPDX-License-Identifier: Apache-2.0
# Ruff rule DTZ007 (flake8-datetimez): call datetime strptime without zone
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_dtz007

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-DTZ007",
	"name": "call datetime strptime without zone",
	"description": "Naive datetime constructed using `datetime.datetime.strptime()` without %z",
	"help_uri": "https://docs.astral.sh/ruff/rules/call-datetime-strptime-without-zone/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-datetimez", "dtz"],
	"ruff_code": "DTZ007",
	"ruff_linter": "flake8-datetimez",
	"ruff_name": "call-datetime-strptime-without-zone",
	"ruff_since": "v0.0.188",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bdatetime\.strptime\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bdatetime\.strptime\s*\(`, line)
	not i in masked
	helpers.not_comment(line)
	not regex.match(`%z`, line)
	not regex.match(`tzinfo`, line)
	not regex.match(`astimezone`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "datetime.strptime() returns naive datetime",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
