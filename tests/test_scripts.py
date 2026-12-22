"""Guards in the data-refresh scripts."""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


@pytest.mark.parametrize(("new", "refused"), [(100, False), (95, False), (94, True), (0, True)])
def test_refuse_shrinkage(monkeypatch: pytest.MonkeyPatch, new: int, refused: bool) -> None:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    from build_exploit_index import refuse_shrinkage

    if refused:
        with pytest.raises(SystemExit, match="refusing to write"):
            refuse_shrinkage("entries", new, 100)
    else:
        refuse_shrinkage("entries", new, 100)


def test_losing_one_small_source_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1 Metasploit CVE among 100: the total barely moves when it disappears.
    monkeypatch.syspath_prepend(str(SCRIPTS))
    import build_exploit_index as script

    edb = "id,codes\n" + "".join(f"{i},CVE-2020-{i:04d}\n" for i in range(1, 100))
    msf = {"m": {"fullname": "exploit/x", "references": ["CVE-2021-0001"]}}
    nuclei = {"ID": "CVE-2020-0001", "file_path": "x.yaml"}
    out = tmp_path / "index.json.gz"
    monkeypatch.setattr(script, "_OUT", out)
    files = {"edb": edb, "msf": json.dumps(msf), "nuclei": json.dumps(nuclei)}
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    args = [part for name in files for part in (f"--{name}", str(tmp_path / name))]
    monkeypatch.setattr(sys, "argv", ["build_exploit_index.py", *args])
    assert script.main() == 0
    before = out.read_bytes()

    (tmp_path / "msf").write_text("{}")
    with pytest.raises(SystemExit, match="msf_modules"):
        script.main()
    assert out.read_bytes() == before
    assert len(json.loads(gzip.decompress(before))["cves"]) == 100


def test_equal_content_is_not_rewritten(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Same content, other gzip header: git would report a change that isn't one.
    monkeypatch.syspath_prepend(str(SCRIPTS))
    from build_exploit_index import write_if_changed

    path = tmp_path / "data.json.gz"
    original = gzip.compress(b"{}", mtime=1_700_000_000)
    path.write_bytes(original)
    assert write_if_changed(path, b"{}") is False
    assert path.read_bytes() == original
    assert write_if_changed(path, b"[]") is True
    assert gzip.decompress(path.read_bytes()) == b"[]"
