from unittest.mock import MagicMock, patch

import pytest

from src.database.models import LLMProvider, SourceControlConfig, UserPreferences


@pytest.fixture(autouse=True)
def mock_db(mocker):
    mocker.patch("src.services.config_service.init_db")
    mocker.patch("src.services.config_service._enc.encrypt", side_effect=lambda x: f"ENC({x})")
    mocker.patch("src.services.config_service._enc.decrypt", side_effect=lambda x: x.replace("ENC(", "").rstrip(")"))


def _make_session_mock(mocker, return_value=None):
    session = MagicMock()
    query_mock = MagicMock()
    query_mock.filter_by.return_value.first.return_value = return_value
    query_mock.all.return_value = return_value or []
    session.query.return_value = query_mock
    mocker.patch("src.services.config_service.get_session_factory", return_value=lambda: session)
    return session


def test_add_llm_provider(mocker):
    session = _make_session_mock(mocker)
    from src.services.config_service import ConfigService
    ConfigService().add_llm_provider("anthropic", "sk-abc", "claude-sonnet-4-6", is_default=True)
    session.add.assert_called_once()
    session.commit.assert_called_once()


def test_get_default_llm_provider_returns_none_when_missing(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().get_default_llm_provider()
    assert result is None


def test_add_source_control(mocker):
    session = _make_session_mock(mocker)
    from src.services.config_service import ConfigService
    ConfigService().add_source_control("azure-devops", "myorg", "myproject", "pat123", is_default=True)
    session.add.assert_called_once()


def test_set_and_get_preference_new(mocker):
    session = _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    ConfigService().set_preference("default_branch", "develop")
    session.add.assert_called_once()
    session.commit.assert_called_once()


def test_get_preference_returns_default_when_missing(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().get_preference("nonexistent", "fallback")
    assert result == "fallback"


def test_get_pat_decrypts(mocker):
    mocker.patch("src.services.config_service.init_db")
    mocker.patch("src.services.config_service._enc.decrypt", return_value="decrypted-pat")
    from src.services.config_service import ConfigService
    sc = SourceControlConfig(pat_token_encrypted="ENC(some-pat)")
    result = ConfigService().get_pat(sc)
    assert result == "decrypted-pat"


def test_set_nvd_api_key_stores_encrypted(mocker):
    session = _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    ConfigService().set_nvd_api_key("nvd-test-key-123")
    session.add.assert_called_once()
    # Verify value stored is encrypted (not plaintext)
    added_obj = session.add.call_args[0][0]
    assert added_obj.value != "nvd-test-key-123"
    assert added_obj.value.startswith("ENC(")


def test_get_nvd_api_key_returns_decrypted(mocker):
    pref = UserPreferences(key="nvd_api_key", value="ENC(nvd-test-key-123)")
    mocker.patch("src.services.config_service.init_db")
    mocker.patch("src.services.config_service._enc.decrypt", return_value="nvd-test-key-123")
    session = MagicMock()
    session.query.return_value.filter_by.return_value.first.return_value = pref
    mocker.patch("src.services.config_service.get_session_factory", return_value=lambda: session)
    from src.services.config_service import ConfigService
    result = ConfigService().get_nvd_api_key()
    assert result == "nvd-test-key-123"


def test_get_nvd_api_key_returns_none_when_not_set(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().get_nvd_api_key()
    assert result is None


def test_set_default_llm_provider_clears_others(mocker):
    provider = LLMProvider()
    provider.id = 2
    provider.is_default = False
    session = _make_session_mock(mocker, return_value=provider)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_llm_provider(2)
    assert result is True
    assert provider.is_default is True
    session.query.return_value.update.assert_called_once_with({"is_default": False})
    session.commit.assert_called_once()


def test_set_default_llm_provider_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_llm_provider(999)
    assert result is False


def test_set_default_source_control_clears_others(mocker):
    sc = SourceControlConfig()
    sc.id = 3
    sc.platform = "azure-devops"
    sc.is_default = False
    session = _make_session_mock(mocker, return_value=sc)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_source_control(3)
    assert result is True
    assert sc.is_default is True
    session.query.return_value.filter_by.return_value.update.assert_called_once_with({"is_default": False})
    session.commit.assert_called_once()


def test_set_default_source_control_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_source_control(999)
    assert result is False


def test_delete_source_control(mocker):
    sc = SourceControlConfig()
    sc.id = 1
    session = _make_session_mock(mocker, return_value=sc)
    from src.services.config_service import ConfigService
    result = ConfigService().delete_source_control(1)
    assert result is True
    session.delete.assert_called_once_with(sc)
    session.commit.assert_called_once()


def test_delete_source_control_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().delete_source_control(999)
    assert result is False
