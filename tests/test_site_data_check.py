"""Pages must validate the file it will actually upload, even outside Git."""

import pytest

from scripts import generate_site_data as site


def test_committed_snapshot_passes_the_pages_gate():
    assert site.main(["--check"]) == 0


@pytest.fixture
def snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "build_payload", lambda: {"modelCount": 1, "label": "café"})
    out = tmp_path / "private-directory" / "data.json"
    assert site.main(["--out", str(out)]) == 0
    return out


def test_check_accepts_exact_generated_bytes_without_writing(snapshot, monkeypatch, capsys):
    assert snapshot.read_bytes() == b'{\n  "modelCount": 1,\n  "label": "caf\\u00e9"\n}\n'
    capsys.readouterr()
    monkeypatch.setattr(site.Path, "mkdir", lambda *a, **kw: pytest.fail("unexpected directory creation"))
    monkeypatch.setattr(site.Path, "write_bytes", lambda *a, **kw: pytest.fail("unexpected write"))
    assert site.main(["--check", "--out", str(snapshot)]) == 0
    assert "up to date" in capsys.readouterr().out


@pytest.mark.parametrize("change", [
    lambda raw: raw.replace(b": 1", b": 2"),
    lambda raw: raw.rstrip(),
    lambda raw: raw.replace(b"\n", b"\r\n"),
    lambda raw: raw + b"private-value" * 1000,
    lambda raw: b"\xff",
])
def test_check_rejects_drift_without_repair_or_disclosure(snapshot, change, capsys):
    changed = change(snapshot.read_bytes())
    snapshot.write_bytes(changed)
    capsys.readouterr()
    assert site.main(["--out", str(snapshot), "--check"]) == 1
    result = capsys.readouterr()
    assert not result.out and "stale" in result.err
    assert "private" not in result.err
    assert snapshot.read_bytes() == changed


def test_check_does_not_create_missing_tree(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(site, "build_payload", lambda: {"modelCount": 0})
    out = tmp_path / "private-directory" / "data.json"
    assert site.main(["--check", "--out", str(out)]) == 1
    assert not out.parent.exists()
    message = capsys.readouterr().err
    assert "missing" in message and "private" not in message


def test_check_rejects_link_to_matching_snapshot(snapshot):
    link = snapshot.with_name("link.json")
    try:
        link.symlink_to(snapshot)
    except (NotImplementedError, OSError):
        pytest.skip("symlinks unavailable")
    assert site.main(["--check", "--out", str(link)]) == 1
    assert link.is_symlink()


def test_nonfinite_payload_never_replaces_a_snapshot(snapshot, monkeypatch):
    before = snapshot.read_bytes()
    monkeypatch.setattr(site, "build_payload", lambda: {"modelCount": 1, "score": float("nan")})
    with pytest.raises(ValueError):
        site.main(["--out", str(snapshot)])
    assert snapshot.read_bytes() == before
