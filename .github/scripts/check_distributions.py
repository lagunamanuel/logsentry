"""Check the two release artifacts from a clean build directory."""

import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

from readme_renderer.markdown import render


project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
description = Path(project["readme"]).read_text(encoding="utf-8").strip()
license_text = Path("LICENSE").read_bytes()
manual = Path("docs/logsentry.1").read_bytes()
dist = Path("dist")
wheel, = dist.glob("*.whl")
sdist, = dist.glob("*.tar.gz")


def check_metadata(raw):
    metadata = BytesParser().parsebytes(raw)
    assert metadata["Name"] == project["name"]
    assert metadata["Version"] == project["version"]
    assert metadata["Requires-Python"] == project["requires-python"]
    assert metadata["License-Expression"] == project["license"]
    assert metadata["License-File"] == "LICENSE"
    assert metadata["Description-Content-Type"] == "text/markdown"
    assert metadata.get_payload(decode=True).decode("utf-8").strip() == description


with zipfile.ZipFile(wheel) as archive:
    metadata_path, = (p for p in archive.namelist() if p.endswith(".dist-info/METADATA"))
    check_metadata(archive.read(metadata_path))
    man_path, = (p for p in archive.namelist() if p.endswith(".data/data/share/man/man1/logsentry.1"))
    assert archive.read(man_path) == manual
    assert archive.read(metadata_path.removesuffix("METADATA") + "licenses/LICENSE") == license_text

with tarfile.open(sdist) as archive:
    root = sdist.name.removesuffix(".tar.gz")
    check_metadata(archive.extractfile(f"{root}/PKG-INFO").read())
    assert archive.extractfile(f"{root}/LICENSE").read() == license_text
    assert archive.extractfile(f"{root}/docs/logsentry.1").read() == manual

assert render(description), "PyPI description rendered as empty Markdown"
print(f"Verified {wheel.name} and {sdist.name}")
