from unittest.mock import patch

import pytest

from src.utils.tool_validator import ToolValidator


def test_assert_all_present_passes_when_tools_found():
    with patch("shutil.which", return_value="/usr/bin/tool"):
        ToolValidator().assert_all_present()  # should not raise


def test_assert_all_present_raises_when_tool_missing():
    with patch("shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="Missing required scanner"):
            ToolValidator().assert_all_present()
