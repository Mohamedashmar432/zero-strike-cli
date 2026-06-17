from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from src.database.connection import get_session_factory, init_db
from src.database.models import LLMProvider, SourceControlConfig, UserPreferences
from src.utils.encryption import EncryptionService

_enc = EncryptionService()


def _session() -> Session:
    init_db()
    return get_session_factory()()


class ConfigService:
    # ─── LLM Providers ────────────────────────────────────────────────

    def add_llm_provider(
        self,
        provider_name: str,
        api_key: str,
        model_name: str,
        base_url: str | None = None,
        is_default: bool = False,
    ) -> LLMProvider:
        session = _session()
        try:
            if is_default:
                session.query(LLMProvider).update({"is_default": False})

            provider = LLMProvider(
                provider_name=provider_name,
                api_key_encrypted=_enc.encrypt(api_key),
                base_url_encrypted=_enc.encrypt(base_url) if base_url else None,
                model_name=model_name,
                is_default=is_default,
            )
            session.add(provider)
            session.commit()
            session.refresh(provider)
            return provider
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_default_llm_provider(self) -> LLMProvider | None:
        session = _session()
        try:
            return session.query(LLMProvider).filter_by(is_default=True).first()
        finally:
            session.close()

    def get_llm_provider_by_name(self, provider_name: str) -> LLMProvider | None:
        """Return the saved provider matching provider_name (prefers default if multiple saved)."""
        session = _session()
        try:
            rows = (
                session.query(LLMProvider)
                .filter(LLMProvider.provider_name == provider_name.lower())
                .order_by(LLMProvider.is_default.desc())
                .all()
            )
            return rows[0] if rows else None
        finally:
            session.close()

    def list_llm_providers(self) -> list[LLMProvider]:
        session = _session()
        try:
            return session.query(LLMProvider).all()
        finally:
            session.close()

    def delete_llm_provider(self, provider_id: int) -> bool:
        session = _session()
        try:
            row = session.query(LLMProvider).filter_by(id=provider_id).first()
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def set_default_llm_provider(self, provider_id: int) -> bool:
        session = _session()
        try:
            row = session.query(LLMProvider).filter_by(id=provider_id).first()
            if not row:
                return False
            session.query(LLMProvider).update({"is_default": False})
            row.is_default = True
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_llm_api_key(self, provider: LLMProvider) -> str:
        return _enc.decrypt(provider.api_key_encrypted)

    def get_llm_base_url(self, provider: LLMProvider) -> str | None:
        if provider.base_url_encrypted:
            return _enc.decrypt(provider.base_url_encrypted)
        return None

    # ─── Source Control ───────────────────────────────────────────────

    def add_source_control(
        self,
        platform: str,
        organization: str,
        project: str,
        pat_token: str,
        is_default: bool = False,
    ) -> SourceControlConfig:
        session = _session()
        try:
            if is_default:
                session.query(SourceControlConfig).filter_by(platform=platform).update({"is_default": False})

            config = SourceControlConfig(
                platform=platform,
                organization=organization,
                project=project,
                pat_token_encrypted=_enc.encrypt(pat_token),
                is_default=is_default,
            )
            session.add(config)
            session.commit()
            session.refresh(config)
            return config
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def set_default_source_control(self, config_id: int) -> bool:
        session = _session()
        try:
            row = session.query(SourceControlConfig).filter_by(id=config_id).first()
            if not row:
                return False
            session.query(SourceControlConfig).filter_by(platform=row.platform).update({"is_default": False})
            row.is_default = True
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_default_source_control(self, platform: str = "azure-devops") -> SourceControlConfig | None:
        session = _session()
        try:
            return session.query(SourceControlConfig).filter_by(platform=platform, is_default=True).first()
        finally:
            session.close()

    def list_source_controls(self) -> list[SourceControlConfig]:
        session = _session()
        try:
            return session.query(SourceControlConfig).all()
        finally:
            session.close()

    def get_pat(self, config: SourceControlConfig) -> str:
        return _enc.decrypt(config.pat_token_encrypted)

    def delete_source_control(self, config_id: int) -> bool:
        session = _session()
        try:
            row = session.query(SourceControlConfig).filter_by(id=config_id).first()
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    # ─── Preferences ─────────────────────────────────────────────────

    def set_preference(self, key: str, value: str) -> None:
        session = _session()
        try:
            existing = session.query(UserPreferences).filter_by(key=key).first()
            if existing:
                existing.value = value
                existing.updated_at = datetime.utcnow()
            else:
                session.add(UserPreferences(key=key, value=value))
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_preference(self, key: str, default: str = "") -> str:
        session = _session()
        try:
            pref = session.query(UserPreferences).filter_by(key=key).first()
            return pref.value if pref else default
        finally:
            session.close()

    # ─── NVD Configuration ───────────────────────────────────────────────

    def set_nvd_api_key(self, api_key: str) -> None:
        """Store NVD API key encrypted in UserPreferences."""
        encrypted = _enc.encrypt(api_key)
        session = _session()
        try:
            existing = session.query(UserPreferences).filter_by(key="nvd_api_key").first()
            if existing:
                existing.value = encrypted
                existing.updated_at = datetime.utcnow()
            else:
                session.add(UserPreferences(key="nvd_api_key", value=encrypted))
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_nvd_api_key(self) -> str | None:
        """Return decrypted NVD API key, or None if not configured."""
        session = _session()
        try:
            pref = session.query(UserPreferences).filter_by(key="nvd_api_key").first()
            if not pref:
                return None
            return _enc.decrypt(pref.value)
        finally:
            session.close()
