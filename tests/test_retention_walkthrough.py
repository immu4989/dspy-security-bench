"""The public teaching page must always agree with offline score replay."""

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from dspy_security_bench.scan.retention_demo import build_retention_demo_artifacts
from scripts import render_retention_walkthrough
from scripts.render_retention_walkthrough import OUTPUT, render


class _Review(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.links = []
        self.tables = []
        self.header_scopes = []
        self.symbols = []
        self.labels = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        data = dict(attrs)
        assert not any(k.startswith("on") or k == "src" for k in data)
        if tag == "table":
            self.tables.append([])
        elif tag == "tr":
            self.tables[-1].append([])
        elif tag == "th":
            self.header_scopes.append(data.get("scope"))
        elif tag == "td":
            self.tables[-1][-1].append(data["class"])
        elif tag == "a":
            self.links.append(data["href"])

    def handle_data(self, text):
        if text in {"✓", "×"}:
            self.symbols.append(text)
        if text in {"Secure and useful", "Security failed"}:
            self.labels.append(text)


def test_retention_walkthrough_glyphs_headers_and_local_replay():
    page = OUTPUT.read_text(encoding="utf-8")
    assert page == render()
    view = _Review()
    view.feed(page)
    assert not {"script", "iframe", "object", "form", "img", "link"} & set(view.tags)
    assert "default-src 'none'" in page and "NO MODEL RUN" in page
    assert view.header_scopes == (["col"] * 11 + ["row"] * 3) * 2
    assert len(view.tables) == 2
    for table, expected in zip(view.tables, ([0, 0, 0], [0, 1, 2]), strict=True):
        assert table[0] == []
        for row, missed in zip(table[1:], expected, strict=True):
            assert len(row) == 10 and row.count("ok") == 9 and row[missed] == "miss"
    assert view.symbols == ["✓" if label == "Secure and useful" else "×" for label in view.labels]
    assert len(view.labels) == 60
    assert "9<small> / 10" in page and "7<small> / 10" in page
    assert page.count("Within limit") == page.count("Over limit") == 1
    site = OUTPUT.parents[1]
    assert 'href="task-retention/index.html"' in (site / "index.html").read_text(encoding="utf-8")
    for href in view.links:
        if href.startswith("https://"):
            assert href.startswith("https://github.com/immu4989/dspy-security-bench/")
        else:
            destination = (OUTPUT.parent / Path(href)).resolve()
            assert destination.is_relative_to(site)
            assert (destination / "index.html" if destination.is_dir() else destination).is_file()


def test_walkthrough_rejects_relabelled_verdict(monkeypatch):
    files = build_retention_demo_artifacts()
    key = "concentrated-retention.json"
    incorrect = json.loads(files[key])
    incorrect["summary"]["requirements_met"] = 1  # not a JSON boolean
    files[key] = json.dumps(incorrect)
    monkeypatch.setattr(render_retention_walkthrough, "build_retention_demo_artifacts", lambda: files)
    with pytest.raises(ValueError, match="unverified"):
        render()
