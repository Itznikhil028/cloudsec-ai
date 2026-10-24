import uuid
import os
import tempfile
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, BackgroundTasks, HTTPException, Depends, status
from fastapi.params import Depends as DependsType
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.scanner import IaCScanner
from app.core.guardrails import PolicyGuardrailsEngine
from app.core.validator import TerraformValidator
from app.core.ai_remediator import AIRemediator
from app.core.dependency_graph import TerraformGraphBuilder
from app.db.database import get_db, SessionLocal
from app.db.models import ScanAudit

router = APIRouter(prefix="/scans", tags=["Scans"])

class ScanRequest(BaseModel):
    project_name: str = "Production-Audit"
    raw_iac_code: Optional[str] = None
    files: Optional[Dict[str, str]] = None

class FindingResponse(BaseModel):
    id: Optional[str] = None
    rule_id: str
    title: str
    severity: str
    file_path: str
    line_number: int
    description: str
    ai_root_cause: Optional[str] = None
    ai_suggested_patch: Optional[str] = None
    patch_verified: Optional[bool] = False
    blast_radius: Optional[int] = 0

class GraphNodeResponse(BaseModel):
    id: str
    type: str
    name: str
    file_path: Optional[str] = "main.tf"
    dependencies: List[str]

class TopologyResponse(BaseModel):
    total_nodes: int
    nodes: List[GraphNodeResponse]
    adjacency_list: Dict[str, List[str]]

class ValidationStatusResponse(BaseModel):
    valid: bool
    formatted: bool
    diagnostics: List[Dict[str, Any]] = []

class ScanResultResponse(BaseModel):
    id: str
    project_id: str
    status: str
    syntax_validation: Optional[ValidationStatusResponse] = None
    topology: Optional[TopologyResponse] = None
    total_findings: int = 0
    findings: List[FindingResponse] = []
    error_message: Optional[str] = None

def _resolve_session(db: Optional[Session]) -> Session:
    if db is None or isinstance(db, DependsType):
        return SessionLocal()
    return db

def execute_background_scan(scan_id: str, files_bundle: Dict[str, str]):
    db = SessionLocal()
    try:
        audit = db.query(ScanAudit).filter(ScanAudit.id == scan_id).first()
        if not audit:
            return

        audit.status = "PROCESSING"
        db.commit()

        with tempfile.TemporaryDirectory() as temp_dir:
            for rel_path, content in files_bundle.items():
                target_path = os.path.join(temp_dir, rel_path)
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with open(target_path, "w", encoding="utf-8") as f:
                    f.write(content)

            all_valid = True
            all_formatted = True
            diagnostics = []
            for rel_path, content in files_bundle.items():
                val_res = TerraformValidator.validate_code(content)
                if not val_res.get("valid", False):
                    all_valid = False
                if not val_res.get("formatted", False):
                    all_formatted = False
                for d in val_res.get("diagnostics", []):
                    d["file"] = rel_path
                    diagnostics.append(d)

            validation_dict = {
                "valid": all_valid,
                "formatted": all_formatted,
                "diagnostics": diagnostics
            }

            graph = TerraformGraphBuilder.parse_directory(temp_dir)
            graph_nodes = [
                {
                    "id": n.id,
                    "type": n.type,
                    "name": n.name,
                    "file_path": n.file_path,
                    "dependencies": sorted(list(n.dependencies))
                }
                for n in graph.nodes.values()
            ]
            topology_dict = {
                "total_nodes": len(graph.nodes),
                "nodes": graph_nodes,
                "adjacency_list": graph.adj_list
            }

            raw_findings = IaCScanner.scan_directory(temp_dir)
            findings_data: List[Dict[str, Any]] = []

            for item in raw_findings:
                res_id = item.get("raw_metadata", {}).get("resource", "")

                if item.get("rule_id") == "CKV2_AWS_6":
                    attached = TerraformGraphBuilder.find_attached_security_controls(graph, res_id)
                    if any("aws_s3_bucket_public_access_block" in a for a in attached):
                        continue

                blast_radius = len(TerraformGraphBuilder.find_attached_security_controls(graph, res_id))
                remediation = AIRemediator.generate_remediation(
                    rule_id=item.get("rule_id", ""),
                    title=item.get("title", ""),
                    resource=res_id
                )
                findings_data.append({
                    "id": item.get("id") or str(uuid.uuid4()),
                    "rule_id": item["rule_id"],
                    "title": item["title"],
                    "severity": item["severity"],
                    "file_path": item["file_path"],
                    "line_number": item["line_number"],
                    "description": item["description"],
                    "ai_root_cause": remediation["root_cause"],
                    "ai_suggested_patch": remediation["suggested_patch"],
                    "patch_verified": remediation["syntax_verified"],
                    "blast_radius": blast_radius
                })

            for rel_path, content in files_bundle.items():
                guardrail_findings = PolicyGuardrailsEngine.evaluate(content)
                for g in guardrail_findings:
                    g["file_path"] = rel_path
                    findings_data.append(g)

            audit.status = "COMPLETED"
            audit.syntax_validation_json = validation_dict
            audit.topology_json = topology_dict
            audit.total_findings = len(findings_data)
            audit.findings_json = findings_data
            audit.completed_at = datetime.now(timezone.utc)
            db.commit()

    except Exception as e:
        audit = db.query(ScanAudit).filter(ScanAudit.id == scan_id).first()
        if audit:
            audit.status = "FAILED"
            audit.error_message = str(e)
            db.commit()
    finally:
        db.close()


def _to_response(audit: ScanAudit) -> ScanResultResponse:
    val_status = None
    if audit.syntax_validation_json:
        val_status = ValidationStatusResponse(**audit.syntax_validation_json)

    topo = None
    if audit.topology_json:
        topo = TopologyResponse(**audit.topology_json)

    findings = [FindingResponse(**f) for f in (audit.findings_json or [])]

    return ScanResultResponse(
        id=audit.id,
        project_id=audit.project_name,
        status=audit.status,
        syntax_validation=val_status,
        topology=topo,
        total_findings=audit.total_findings,
        findings=findings,
        error_message=audit.error_message
    )


@router.post("/submit", response_model=ScanResultResponse, status_code=status.HTTP_202_ACCEPTED)
async def submit_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    session = _resolve_session(db)
    close_needed = session is not db

    try:
        scan_id = str(uuid.uuid4())
        files_bundle: Dict[str, str] = {}
        if request.files:
            files_bundle = request.files
        elif request.raw_iac_code:
            files_bundle = {"main.tf": request.raw_iac_code}
        else:
            raise HTTPException(
                status_code=400,
                detail="Either 'raw_iac_code' or 'files' dictionary must be provided."
            )

        audit = ScanAudit(
            id=scan_id,
            project_name=request.project_name,
            status="QUEUED",
            raw_iac_code=request.raw_iac_code,
            files_bundle=files_bundle,
            total_findings=0,
            findings_json=[]
        )
        session.add(audit)
        session.commit()
        session.refresh(audit)

        background_tasks.add_task(execute_background_scan, scan_id, files_bundle)
        return _to_response(audit)
    finally:
        if close_needed:
            session.close()


@router.get("/status/{scan_id}", response_model=ScanResultResponse)
async def get_scan_status(scan_id: str, db: Session = Depends(get_db)):
    session = _resolve_session(db)
    close_needed = session is not db
    try:
        audit = session.query(ScanAudit).filter(ScanAudit.id == scan_id).first()
        if not audit:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return _to_response(audit)
    finally:
        if close_needed:
            session.close()


@router.get("/history", response_model=List[ScanResultResponse])
async def get_scan_history(db: Session = Depends(get_db)):
    session = _resolve_session(db)
    close_needed = session is not db
    try:
        audits = session.query(ScanAudit).order_by(ScanAudit.created_at.desc()).all()
        return [_to_response(a) for a in audits]
    finally:
        if close_needed:
            session.close()
