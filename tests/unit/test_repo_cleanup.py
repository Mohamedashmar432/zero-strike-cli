from pathlib import Path

import pytest

from src.utils.repo_cleanup import RepoCleanup


def test_destroy_removes_directory(tmp_path: Path):
    target = tmp_path / "repo"
    target.mkdir()
    (target / "file.txt").write_text("hello")
    RepoCleanup().destroy(target)
    assert not target.exists()


def test_destroy_is_noop_when_dir_missing(tmp_path: Path):
    nonexistent = tmp_path / "does_not_exist"
    RepoCleanup().destroy(nonexistent)  # should not raise


def test_destroy_removes_readonly_git_objects(tmp_path: Path):
    """Read-only files (like .git/objects on Windows) must be deleted on first attempt."""
    repo = tmp_path / "repo"
    obj_dir = repo / ".git" / "objects" / "0d"
    obj_dir.mkdir(parents=True)
    obj_file = obj_dir / "d3168ad90667559e16fb23e1fab9f254cd137c"
    obj_file.write_text("git object")

    import stat
    obj_file.chmod(stat.S_IREAD)  # mark read-only, as Git does on Windows

    RepoCleanup().destroy(repo)
    assert not repo.exists()


def test_destroy_retries_on_permission_error(tmp_path: Path, mocker):
    target = tmp_path / "locked_repo"
    target.mkdir()

    call_count = {"n": 0}
    original_rmtree = __import__("shutil").rmtree

    def flaky_rmtree(path, *args, **kwargs):
        call_count["n"] += 1
        if call_count["n"] < 2:
            raise PermissionError("File locked")
        original_rmtree(path, *args, **kwargs)

    mocker.patch("shutil.rmtree", side_effect=flaky_rmtree)
    mocker.patch("time.sleep")  # speed up test

    RepoCleanup().destroy(target)
    assert call_count["n"] == 2
