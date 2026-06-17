from pathlib import Path
from src.utils.path_utils import relativize_path


def test_strips_repo_root_windows_absolute():
    repo = Path("C:/Users/user/temp/scan_abc/myrepo")
    result = relativize_path("C:/Users/user/temp/scan_abc/myrepo/backend/app.py", repo)
    assert result == "backend/app.py"


def test_strips_repo_root_posix_absolute():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("/tmp/scan_abc/myrepo/src/main.py", repo)
    assert result == "src/main.py"


def test_already_relative_passthrough():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("backend/app.py", repo)
    assert result == "backend/app.py"


def test_empty_path_returns_empty():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("", repo)
    assert result == ""


def test_path_outside_repo_returns_basename():
    repo = Path("/tmp/scan_abc/myrepo")
    result = relativize_path("/completely/different/path/file.py", repo)
    assert result == "file.py"


def test_uses_forward_slashes():
    repo = Path("C:/Users/user/temp/scan_abc/myrepo")
    result = relativize_path("C:\\Users\\user\\temp\\scan_abc\\myrepo\\backend\\app.py", repo)
    assert "/" in result
    assert "\\" not in result
