import os
import stat

import pytest

from logsentry import reporter


@pytest.fixture(params=["csv", "json"])
def export(request):
    if request.param == "csv":
        return reporter.export_to_csv, [{"ip": "192.0.2.1"}]
    return reporter.export_to_json, {"ip": "192.0.2.1"}


@pytest.mark.parametrize("existing", [False, True])
def test_new_and_replaced_reports_are_private(tmp_path, export, existing):
    write, data = export
    path = tmp_path / "report"
    if existing:
        path.write_bytes(b"previous")
        path.chmod(0o644)
        previous = path.stat()
    write(data, str(path))
    assert b"192.0.2.1" in path.read_bytes()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        if existing:
            assert not os.path.samestat(previous, path.stat())
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_partial_write_preserves_previous_report(tmp_path, export, monkeypatch, error):
    write, data = export
    path = tmp_path / "report"
    path.write_bytes(b"previous")

    def fail(*args, **kwargs):
        raise error("interrupted")

    if write is reporter.export_to_csv:
        # The CSV header has already been written.
        monkeypatch.setattr(reporter.csv.DictWriter, "writerows", fail)
    else:
        def partial_json(obj, stream, **kwargs):
            stream.write("{")
            fail()

        monkeypatch.setattr(reporter.json, "dump", partial_json)
    with pytest.raises(error, match="interrupted"):
        write(data, str(path))
    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_replace_leaves_no_new_report(tmp_path, export, monkeypatch):
    write, data = export

    def fail(source, destination):
        assert os.path.samefile(os.path.dirname(source), tmp_path)
        raise PermissionError("cannot replace")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(PermissionError, match="cannot replace"):
        write(data, str(tmp_path / "report"))
    assert not list(tmp_path.iterdir())


def test_recheck_destination_before_replacing(tmp_path, monkeypatch):
    path = tmp_path / "report"
    original_dump = reporter.json.dump

    def create_link_during_write(*args, **kwargs):
        original_dump(*args, **kwargs)
        path.symlink_to(tmp_path / "other")

    monkeypatch.setattr(reporter.json, "dump", create_link_during_write)
    with pytest.raises(OSError):
        reporter.export_to_json({}, str(path))
    assert path.is_symlink()
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "directory"])
def test_reject_unsafe_destination(tmp_path, export, kind):
    write, data = export
    target = tmp_path / "original"
    path = tmp_path / "report"
    if kind != "dangling":
        target.write_bytes(b"previous")
    if kind == "hardlink":
        os.link(target, path)
    elif kind == "directory":
        path.mkdir()
    else:
        path.symlink_to(target)
    with pytest.raises(OSError):
        write(data, str(path))
    if kind == "dangling":
        assert not target.exists()
    else:
        assert target.read_bytes() == b"previous"
    if kind == "hardlink":
        assert path.samefile(target)
    elif kind == "directory":
        assert path.is_dir()
    else:
        assert path.is_symlink()
