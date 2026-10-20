import warnings
import zipfile

import pytest

from api.app.errors import Problem
from api.app.storage.apk import validate_archive


def make_archive(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for name, data in entries:
                archive.writestr(name, data)


@pytest.fixture
def base():
    return [("AndroidManifest.xml", b"<manifest/>"), ("classes.dex", b"dex\n035\0test")]


@pytest.mark.parametrize("bad_name", ["../escape", "/absolute", "C:/drive", "dir/../escape"])
def test_rejects_unsafe_paths(tmp_path, base, bad_name):
    path = tmp_path / "unsafe.apk"
    make_archive(path, base + [(bad_name, b"x")])
    with pytest.raises(Problem) as caught:
        validate_archive(str(path))
    assert caught.value.status == 422


def test_rejects_backslash_path(tmp_path, base):
    path = tmp_path / "backslash.apk"
    make_archive(path, base + [("dir/windows", b"x")])
    path.write_bytes(path.read_bytes().replace(b"dir/windows", b"dir\\windows"))
    with pytest.raises(Problem):
        validate_archive(str(path))


def test_rejects_exact_duplicate(tmp_path, base):
    path = tmp_path / "duplicate.apk"
    make_archive(path, base + [("classes.dex", b"different")])
    with pytest.raises(Problem):
        validate_archive(str(path))


def test_accepts_case_distinct_entries_without_extracting(tmp_path, base):
    path = tmp_path / "valid.apk"
    make_archive(path, base + [("res/-n.png", b"a"), ("res/-N.png", b"b")])
    validate_archive(str(path))
    assert not (tmp_path / "res").exists()


def test_rejects_bomb(tmp_path, base):
    path = tmp_path / "bomb.apk"
    make_archive(path, base + [("assets/payload", b"0" * (2 * 1024 * 1024))])
    with pytest.raises(Problem):
        validate_archive(str(path))


def test_requires_dex(tmp_path):
    path = tmp_path / "no-dex.apk"
    make_archive(path, [("AndroidManifest.xml", b"x")])
    with pytest.raises(Problem):
        validate_archive(str(path))
