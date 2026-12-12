# SPDX-License-Identifier: MIT
"""Distinct-operator predicate."""

from __future__ import annotations

from app.services.anonymize.operators import (
    canonicalize_operator_url,
)


def test_canonicalize_strips_scheme_and_lowercases() -> None:
    assert canonicalize_operator_url("https://Foo.Onion/path") == "foo.onion"
    assert canonicalize_operator_url("foo.onion") == "foo.onion"
    assert canonicalize_operator_url("FOO.ONION:443/api") == "foo.onion"
    assert canonicalize_operator_url("") == ""
