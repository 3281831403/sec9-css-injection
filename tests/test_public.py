"""Public contract tests for the CSS declaration sanitiser."""

from __future__ import annotations

import pytest

from cssguard import (
    add_declaration,
    begin_sanitize,
    create_policy,
    normalize_value,
    render_sheet,
    sanitize_declaration,
    sanitize_stylesheet,
    tokenize_declarations,
)

POLICY = create_policy()


def test_public_policy_and_properties() -> None:
    policy = create_policy()
    assert policy["max_length"] == 512
    assert policy["properties"][0] == "background"
    assert create_policy(["Color", "color", "font-size"])["properties"] == ("color", "font-size")
    assert create_policy(["color"], max_length=64)["max_length"] == 64
    assert sanitize_declaration(policy, "color: red") == "color: red"
    assert sanitize_declaration(policy, "COLOR: red") == "color: red"
    assert sanitize_declaration(policy, "  font-size : 12px  ") == "font-size: 12px"
    for text in ("color", "color:", "9color: red", "bad name: red"):
        with pytest.raises(ValueError):
            sanitize_declaration(policy, text)
    for args in (([],), (["bad name"],), (["color"], 0), (["color"], 5000)):
        with pytest.raises(ValueError):
            create_policy(*args)


def test_public_value_normalisation() -> None:
    assert normalize_value("ex/**/pression") == "expression"
    assert normalize_value(r"\65 xpression") == "expression"
    assert normalize_value("rgb(1,   2,   3)") == "rgb(1, 2, 3)"
    assert normalize_value("  red  ") == "red"
    assert normalize_value("a/* one */b/* two */c") == "abc"
    assert normalize_value(r"\000065 xpression") == "expression"
    with pytest.raises(ValueError):
        sanitize_declaration(POLICY, "color: ex/**/pression(alert(1))")
    with pytest.raises(ValueError):
        sanitize_declaration(POLICY, r"color: \65 xpression(alert(1))")


def test_public_forbidden_values() -> None:
    policy = create_policy()
    for text in (
        "color: expression(alert(1))",
        "color: EXPRESSION(alert(1))",
        "color: behavior: url(#default)",
        "color: -moz-binding: url(x)",
        "background: url(http://evil.example/x.png)",
        "background: url(javascript:alert(1))",
        "background: url(data:text/html;base64,AAAA)",
        "content: @import 'x'",
    ):
        with pytest.raises(ValueError):
            sanitize_declaration(policy, text)
    assert sanitize_declaration(policy, "background: url(https://ok.example/x.png)") == (
        "background: url(https://ok.example/x.png)"
    )
    assert sanitize_declaration(policy, "background: url(HTTPS://ok.example/x.png)") == (
        "background: url(HTTPS://ok.example/x.png)"
    )


def test_public_sheet_and_session() -> None:
    tokens = tokenize_declarations(
        "background: url(https://cdn.example.com/a;b.png); color: red"
    )
    assert tokens == ["background: url(https://cdn.example.com/a;b.png)", "color: red"]
    assert tokenize_declarations("color: red;") == ["color: red"]
    assert tokenize_declarations('content: "a;b"; color: red') == [
        'content: "a;b"',
        "color: red",
    ]
    assert sanitize_stylesheet(POLICY, "color: red; font-size: 12px") == (
        "color: red; font-size: 12px"
    )
    state = begin_sanitize(POLICY)
    assert state["phase"] == "opened"
    with pytest.raises(ValueError):
        render_sheet(state)
    state = add_declaration(state, "color: red")
    state = add_declaration(state, "font-size: 12px")
    assert state["phase"] == "collecting"
    rendered = render_sheet(state)
    assert rendered["phase"] == "rendered"
    assert rendered["text"] == "color: red; font-size: 12px"
    with pytest.raises(ValueError):
        add_declaration(rendered, "margin: 0")
    with pytest.raises(ValueError):
        render_sheet(rendered)


def test_public_length_and_canonical_output() -> None:
    tight = create_policy(["color"], max_length=8)
    with pytest.raises(ValueError):
        sanitize_declaration(tight, "color: red")
    assert sanitize_declaration(create_policy(["color"], max_length=10), "color: red") == (
        "color: red"
    )
    with pytest.raises(ValueError):
        sanitize_declaration(POLICY, "color: " + "a" * 600)
    first = sanitize_declaration(POLICY, "color:   red")
    assert sanitize_declaration(POLICY, first) == first
    state = begin_sanitize(POLICY)
    state = add_declaration(state, "color: red")
    state = add_declaration(state, "margin: 0")
    assert render_sheet(state)["text"] == "color: red; margin: 0"