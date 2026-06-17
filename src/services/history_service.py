from __future__ import annotations

from pathlib import Path

from src.database.connection import get_session_factory, init_db
from src.database.models import AuditLog, ScanHistory
from src.schemas.scan_result import ScanResult

_SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _session():
    init_db()
    return get_session_factory()()


class HistoryService:
    def save_scan(self, result: ScanResult, report_path: Path | None, status: str = "completed") -> ScanHistory:
        risk = self._compute_risk_score(result)
        session = _session()
        try:
            record = ScanHistory(
                scan_id=result.scan_id,
                repository=result.repo_url,
                branch=result.branch,
                scan_date=result.scanned_at,
                risk_score=risk,
                report_path=str(report_path) if report_path else None,
                status=status,
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            return record
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_scans(self, limit: int = 50) -> list[ScanHistory]:
        session = _session()
        try:
            return (
                session.query(ScanHistory)
                .order_by(ScanHistory.scan_date.desc())
                .limit(limit)
                .all()
            )
        finally:
            session.close()

    def log_audit(
        self,
        action: str,
        entity_type: str | None = None,
        entity_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        session = _session()
        try:
            session.add(AuditLog(
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                detail=detail,
            ))
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def _compute_risk_score(self, result: ScanResult) -> int | None:
        if not result.enriched_findings:
            return None
        severities = [
            _SEVERITY_SCORE.get(f.severity, 0)
            for f in result.unique_findings
        ]
        return max(severities) if severities else None
