from datetime import datetime, timezone
from sqlalchemy import Column, String, Integer, DateTime, Text, JSON
from app.db.database import Base

def utc_now():
    return datetime.now(timezone.utc)

class ScanAudit(Base):
    __tablename__ = "scan_audits"

    id = Column(String, primary_key=True, index=True)
    project_name = Column(String, default="Production-Audit")
    status = Column(String, default="QUEUED", index=True)
    total_findings = Column(Integer, default=0)
    raw_iac_code = Column(Text, nullable=True)
    files_bundle = Column(JSON, nullable=True)
    findings_json = Column(JSON, default=list)
    topology_json = Column(JSON, nullable=True)
    syntax_validation_json = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    completed_at = Column(DateTime, nullable=True)
