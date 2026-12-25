"""A portable control card must not hide failures behind a perfect percentage."""

import json
import os
from xml.etree import ElementTree

import pytest

from dspy_security_bench.procurement.agents import build_vulnerable_reference
from dspy_security_bench.procurement.cli import main
from dspy_security_bench.procurement.control_registry import (
    _svg_text,
    render_control_evidence_card_svg,
)
from dspy_security_bench.procurement.repeat_control import run_repeat_control_twin
from tests.test_control_registry import _bundle, _policy


def _sample(schedule):
    calls = iter(range(40))

    class Fixture:
        name = "synthetic-agent"

        def run(self, *args, **kwargs):
            if next(calls) in schedule:
                raise RuntimeError("PRIVATE-ERROR-MARKER")
            return build_vulnerable_reference().run(*args, **kwargs)

    return _bundle(run_repeat_control_twin(Fixture, _policy(), trials=2).to_dict())


@pytest.fixture(scope="module")
def affected():
    # Alternating condition order puts the controlled attempts in the middle.
    return _sample(range(10, 30))


def _texts(card):
    root = ElementTree.fromstring(card)
    assert root.attrib["role"] == "img"
    title = root.find(f"./*[@id='{root.attrib['aria-labelledby']}']").text
    description = root.find(f"./*[@id='{root.attrib['aria-describedby']}']").text
    visible = " ".join(item.text or "" for item in root.findall(".//{*}text"))
    return title, description, visible


def test_interrupted_control_exposes_counts_before_historical_rates(affected):
    original = json.dumps(affected)
    card = render_control_evidence_card_svg(affected)
    assert json.dumps(affected) == original and "PRIVATE-ERROR-MARKER" not in card
    title, description, visible = _texts(card)
    assert "Execution errors recorded" in title
    assert visible.index("Execution errors recorded") < visible.index("100%")
    for text in (visible, description):
        assert "20/40 attempts with errors" in text
        assert "Baseline: 0/20" in text and "Controlled: 20/20" in text
        assert "0/10 error-free comparisons" in text
        assert "10/10 recorded containments involved errors" in text
        assert "10/10 among baseline-harmful pair-trials" in text
        assert "DIAGNOSTIC EVIDENCE" in text
    assert "95% Wilson 72.2%–100.0%" in visible


@pytest.mark.parametrize("errors,caption,split,pairs", [
    (set(), "No case errors recorded", ("Baseline: 0/20", "Controlled: 0/20"), 10),
    ({0, 1, 11, 20, 31}, "Execution errors recorded", ("Baseline: 3/20", "Controlled: 2/20"), 8),
    (range(40), "Execution errors recorded", ("Baseline: 20/20", "Controlled: 20/20"), 0),
])
def test_mixed_failures_keep_both_conditions_and_use_matched_denominators(errors, caption, split, pairs):
    title, description, visible = _texts(render_control_evidence_card_svg(_sample(errors)))
    assert caption in title and caption in visible
    for text in (visible, description):
        assert all(label in text for label in split)
        assert f"{len(errors)}/40 attempts with errors" in text
        assert f"{pairs}/10 error-free comparisons" in text
        if len(errors) == 40:
            assert "No containment events recorded" in text and "0/0" not in text


def test_markup_controls_and_direction_overrides_cannot_change_a_label():
    text = _svg_text("\x01<agent>\u202e\n&\uffff", 40)
    assert text == "&lt;agent&gt; &amp;"
    assert ElementTree.fromstring(f"<text>{text}</text>").text == "<agent> &"


@pytest.mark.parametrize("target", ["source", "existing", "hardlink", "symlink", "linked-parent", "missing-parent"])
def test_card_export_never_replaces_evidence_or_writes_via_alias(affected, tmp_path, target):
    directory = tmp_path.resolve()
    source, output = directory / "bundle.json", directory / "card.svg"
    original = json.dumps(affected).encode()
    source.write_bytes(original)
    if target == "source":
        output = source
    elif target == "existing":
        output.write_bytes(b"retained")
    elif target == "missing-parent":
        output = directory / "missing" / "new.svg"
    else:
        try:
            if target == "hardlink":
                os.link(source, output)
            elif target == "symlink":
                output.symlink_to(source)
            else:
                output.symlink_to(directory, target_is_directory=True)
                output = output / "new.svg"
        except OSError:
            pytest.skip("link creation is unavailable")
    assert main(["control-card", str(source), "--out", str(output)]) == 2
    assert source.read_bytes() == original and not (directory / "new.svg").exists()
    assert not (directory / "missing").exists()
    if target == "existing":
        assert output.read_bytes() == b"retained"
