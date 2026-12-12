# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI045 (flake8-pyi): iter method return iterable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi045

import rego.v1

metadata := {
	"id": "RUFF-PYI045",
	"name": "iter method return iterable",
	"description": "`__aiter__` methods should return an `AsyncIterator`, not an `AsyncIterable`",
	"help_uri": "https://docs.astral.sh/ruff/rules/iter-method-return-iterable/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pyi", "pyi"],
	"ruff_code": "PYI045",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "iter-method-return-iterable",
	"ruff_since": "v0.0.271",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
