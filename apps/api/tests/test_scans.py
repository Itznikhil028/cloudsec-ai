import pytest
from fastapi import BackgroundTasks
from app.core.validator import TerraformValidator
from app.core.ai_remediator import AIRemediator
from app.api.v1.scans import submit_scan, get_scan_status, ScanRequest

def test_validator_detects_malformed_hcl():
    broken_code = "resource aws_s3_bucket missing_braces"
    result = TerraformValidator.validate_code(broken_code)
    assert result["valid"] is False

def test_validator_passes_clean_hcl():
    with open("tests/fixtures/sample_infrastructure.tf", "r") as f:
        clean_code = f.read()
    result = TerraformValidator.validate_code(clean_code)
    assert result["valid"] is True

def test_ai_remediator_verification_gate():
    res = AIRemediator.generate_remediation(rule_id="CKV_AWS_21", resource="aws_s3_bucket.test")
    assert res["syntax_verified"] is True
    assert "aws_s3_bucket_versioning" in res["patch"]

@pytest.mark.asyncio
async def test_async_scan_lifecycle():
    with open("tests/fixtures/sample_infrastructure.tf", "r") as f:
        code = f.read()

    bg = BackgroundTasks()
    req = ScanRequest(project_name="CI_Gate_Test", raw_iac_code=code)

    job = await submit_scan(req, bg)
    assert job.status == "QUEUED"
    assert job.id is not None

    for task in bg.tasks:
        await task()

    finished_job = await get_scan_status(job.id)
    assert finished_job.status == "COMPLETED"
    assert finished_job.syntax_validation.valid is True
    assert isinstance(finished_job.findings, list)

@pytest.mark.asyncio
async def test_dependency_graph_and_suppression():
    with open("tests/fixtures/sample_infrastructure.tf", "r") as f:
        code = f.read()

    bg = BackgroundTasks()
    req = ScanRequest(project_name="Topology_Gate_Test", raw_iac_code=code)

    job = await submit_scan(req, bg)
    for task in bg.tasks:
        await task()

    finished_job = await get_scan_status(job.id)
    assert finished_job.status == "COMPLETED"
    assert finished_job.topology is not None
    assert finished_job.topology.total_nodes == 3

    # Ensure CKV2_AWS_6 was suppressed due to attached public access block
    rule_ids = [f.rule_id for f in finished_job.findings]
    assert "CKV2_AWS_6" not in rule_ids

@pytest.mark.asyncio
async def test_multi_file_bundle_scanning():
    files_bundle = {
        "storage.tf": """
resource "aws_s3_bucket" "data_bucket" {
  bucket = "company-distributed-data-lake"
}
""",
        "security.tf": """
resource "aws_s3_bucket_public_access_block" "pab" {
  bucket = aws_s3_bucket.data_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""
    }

    bg = BackgroundTasks()
    req = ScanRequest(project_name="MultiFile_Test", files=files_bundle)

    job = await submit_scan(req, bg)
    for task in bg.tasks:
        await task()

    finished = await get_scan_status(job.id)
    assert finished.status == "COMPLETED"
    assert finished.topology.total_nodes == 2
    
    # Check that nodes preserve their originating file paths
    node_file_map = {n.id: n.file_path for n in finished.topology.nodes}
    assert node_file_map["aws_s3_bucket.data_bucket"] == "storage.tf"
    assert node_file_map["aws_s3_bucket_public_access_block.pab"] == "security.tf"

    # Dependency edge must cross files
    assert "aws_s3_bucket.data_bucket" in finished.topology.adjacency_list["aws_s3_bucket_public_access_block.pab"]
