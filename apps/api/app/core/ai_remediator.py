import os
from typing import Dict, Any, Optional
from app.core.validator import TerraformValidator

try:
    from openai import OpenAI
    openai_client = OpenAI(api_key=os.getenv("OPENAI_API_KEY", "dummy-key"))
except Exception:
    openai_client = None

class AIRemediator:
    """
    Hybrid Remediation Engine:
    - Layer 1: Deterministic CIS Benchmark catalog (0ms latency, high precision).
    - Layer 2: LLM Contextual Synthesis for unmapped/complex resources.
    - Quality Gate: Subprocess HCL syntax & formatting verification.
    """

    REMEDIATION_MAP = {
        "CKV_AWS_24": {
            "root_cause": "Security group allows ingress on port 22 (SSH) from 0.0.0.0/0, exposing instances to brute-force attacks.",
            "patch": """  ingress {\n    description = \"SSH from bastion host only\"\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/16\"]\n  }"""
        },
        "CKV_AWS_23": {
            "root_cause": "Security group or ingress/egress rules lack descriptive metadata, violating CIS audit traceability standards.",
            "patch": """  description = \"Managed security group with least-privilege ingress rules\""""
        },
        "CKV_AWS_18": {
            "root_cause": "S3 bucket access logging is disabled. API and data access requests will not be tracked for audit and forensic review.",
            "patch": """resource \"aws_s3_bucket_logging\" \"prod_storage_logging\" {\n  bucket        = aws_s3_bucket.prod_storage.id\n  target_bucket = \"prod-central-access-logs\"\n  target_prefix = \"log/s3/prod_storage/\"\n}"""
        },
        "CKV_AWS_19": {
            "root_cause": "S3 bucket lacks server-side encryption configuration (SSE-S3 or AWS KMS), storing data at rest in plaintext.",
            "patch": """resource \"aws_s3_bucket_server_side_encryption_configuration\" \"prod_storage_crypto\" {\n  bucket = aws_s3_bucket.prod_storage.id\n\n  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = \"AES256\"\n    }\n  }\n}"""
        },
        "CKV_AWS_21": {
            "root_cause": "S3 bucket versioning is disabled. Objects can be permanently deleted or overwritten without recovery options.",
            "patch": """resource \"aws_s3_bucket_versioning\" \"prod_storage_versioning\" {\n  bucket = aws_s3_bucket.prod_storage.id\n  versioning_configuration {\n    status = \"Enabled\"\n  }\n}"""
        },
        "CKV2_AWS_6": {
            "root_cause": "S3 bucket does not have Public Access Block enabled, risking accidental exposure of data to the public internet.",
            "patch": """resource \"aws_s3_bucket_public_access_block\" \"prod_storage_pab\" {\n  bucket = aws_s3_bucket.prod_storage.id\n\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}"""
        }
    }

    @classmethod
    def generate_remediation(
        cls, 
        rule_id: str = "", 
        title: str = "", 
        resource: str = "", 
        iac_snippet: str = "",
        **kwargs
    ) -> Dict[str, Any]:
        cid = rule_id or kwargs.get("check_id", "")
        t = title or kwargs.get("check_name", "Misconfiguration identified")
        res = resource or kwargs.get("resource", "Unknown Resource")

        # 1. Deterministic Rule Lookup
        if cid in cls.REMEDIATION_MAP:
            root_cause = cls.REMEDIATION_MAP[cid]["root_cause"]
            patch_code = cls.REMEDIATION_MAP[cid]["patch"]
            source = "deterministic_catalog"
        else:
            # 2. Dynamic LLM Fallback (if key is set)
            llm_result = cls._call_llm_for_patch(cid, t, res, iac_snippet)
            if llm_result:
                root_cause = llm_result["root_cause"]
                patch_code = llm_result["patch"]
                source = "generative_ai"
            else:
                root_cause = f"Resource {res} violates CIS compliance check: {t}."
                patch_code = f"# Fix: Implement least-privilege compliance for {cid}"
                source = "static_fallback"

        # 3. Subprocess Validation Gate
        validation_report = cls._verify_patch_syntax(patch_code)

        return {
            "root_cause": root_cause,
            "patch": patch_code,
            "suggested_patch": patch_code,
            "source": source,
            "syntax_verified": validation_report["is_valid"],
            "validation_meta": validation_report
        }

    @classmethod
    def _call_llm_for_patch(cls, rule_id: str, title: str, resource: str, snippet: str) -> Optional[Dict[str, str]]:
        if not openai_client or not os.getenv("OPENAI_API_KEY"):
            return None

        prompt = f"""You are an automated IaC Security Engine.
Fix this Terraform violation:
Rule: {rule_id} - {title}
Resource: {resource}
Context Snippet:
{snippet}

Respond strictly in this format:
ROOT_CAUSE: <one sentence explanation>
PATCH:
<pure valid terraform code snippet only without markdown>
"""
        try:
            resp = openai_client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.1
            )
            text = resp.choices[0].message.content
            parts = text.split("PATCH:")
            cause = parts[0].replace("ROOT_CAUSE:", "").strip()
            patch = parts[1].strip() if len(parts) > 1 else text
            return {"root_cause": cause, "patch": patch}
        except Exception:
            return None

    @classmethod
    def _verify_patch_syntax(cls, patch: str) -> Dict[str, Any]:
        wrapper_hcl = patch if "resource " in patch else f"resource \"aws_dummy\" \"test\" {{\n{patch}\n}}"
        val = TerraformValidator.validate_code(wrapper_hcl)
        return {
            "is_valid": val.get("valid", False),
            "formatted": val.get("formatted", False)
        }
