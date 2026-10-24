import time
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone

# Ensure apps/api is accessible in sys.path for shared core and db imports
current_dir = os.path.dirname(os.path.abspath(__file__))
api_dir = os.path.abspath(os.path.join(current_dir, "..", "api"))
if api_dir not in sys.path:
    sys.path.insert(0, api_dir)

from app.db.database import SessionLocal
from app.db.models import ScanAudit
from app.core.validator import TerraformValidator
from app.core.dependency_graph import TerraformGraphBuilder
from app.core.scanner import IaCScanner
from app.core.ai_remediator import AIRemediator
from app.core.guardrails import PolicyGuardrailsEngine

def process_job(scan_id: str):
    db = SessionLocal()
    try:
        audit = db.query(ScanAudit).filter(ScanAudit.id == scan_id).first()
        if not audit:
            print(f"[Worker] Audit job {scan_id} not found.")
            return

        print(f"[Worker] Starting scan: {scan_id} (Project: {audit.project_name})")
        audit.status = "PROCESSING"
        db.commit()

        files_bundle = audit.files_bundle or {}
        if not files_bundle and audit.raw_iac_code:
            files_bundle = {"main.tf": audit.raw_iac_code}

        with tempfile.TemporaryDirectory() as temp_dir:
            # 1. Materialize multi-file directory structure
            for rel_path, content in files_bundle.items():
                target_path = os.path.join(temp_dir, rel_path)
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                with open(target_path, "w", encoding="utf-8") as f:
                    f.write(content)

            # 2. Syntax validation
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

            # 3. Build Unified Multi-File Dependency Graph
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

            # 4. Multi-File Checkov Static Analysis
            raw_findings = IaCScanner.scan_directory(temp_dir)
            findings_data = []

            for item in raw_findings:
                res_id = item.get("raw_metadata", {}).get("resource", "")

                # Graph Suppression for attached security controls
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

            # 5. Guardrail evaluations
            for rel_path, content in files_bundle.items():
                guardrail_findings = PolicyGuardrailsEngine.evaluate(content)
                for g in guardrail_findings:
                    g["file_path"] = rel_path
                    findings_data.append(g)

            # Persist completed results
            audit.status = "COMPLETED"
            audit.syntax_validation_json = validation_dict
            audit.topology_json = topology_dict
            audit.total_findings = len(findings_data)
            audit.findings_json = findings_data
            audit.completed_at = datetime.now(timezone.utc)
            db.commit()
            print(f"[Worker] Successfully completed scan {scan_id} with {len(findings_data)} findings.")

    except Exception as e:
        audit = db.query(ScanAudit).filter(ScanAudit.id == scan_id).first()
        if audit:
            audit.status = "FAILED"
            audit.error_message = str(e)
            db.commit()
        print(f"[Worker] Error processing scan {scan_id}: {e}")
    finally:
        db.close()

def run_worker_loop(poll_interval: float = 2.0, once: bool = False):
    print(f"[Worker] Engine started. Polling SQLite database for QUEUED tasks...")
    while True:
        db = SessionLocal()
        try:
            queued_audit = db.query(ScanAudit).filter(ScanAudit.status == "QUEUED").order_by(ScanAudit.created_at.asc()).first()
            if queued_audit:
                job_id = queued_audit.id
                db.close()
                process_job(job_id)
            else:
                db.close()
                if once:
                    break
                time.sleep(poll_interval)
        except Exception as e:
            db.close()
            print(f"[Worker] Polling loop error: {e}")
            if once:
                break
            time.sleep(poll_interval)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="Process queued jobs once and exit")
    args = parser.parse_args()
    run_worker_loop(once=args.once)
