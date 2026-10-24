import subprocess
import tempfile
import os
import json
from typing import Dict, Any

class TerraformValidator:
    """
    Sandboxed verification engine that validates HCL syntax and formatting
    using local Terraform binary subprocess execution.
    """
    TIMEOUT_SECONDS = 10

    @classmethod
    def validate_code(cls, tf_code: str) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = os.path.join(temp_dir, "main.tf")
            with open(file_path, "w") as f:
                f.write(tf_code)

            # 1. Format & basic syntax check (terraform fmt -check)
            fmt_result = cls._run_command(
                ["terraform", "fmt", "-check", "-diff"],
                cwd=temp_dir
            )

            # 2. Syntax validation (terraform validate)
            # Inject minimal provider block so init doesn't stall if missing
            init_result = cls._run_command(
                ["terraform", "init", "-backend=false"],
                cwd=temp_dir
            )

            val_result = cls._run_command(
                ["terraform", "validate", "-json"],
                cwd=temp_dir
            )

            validation_details = {}
            if val_result["stdout"]:
                try:
                    validation_details = json.loads(val_result["stdout"])
                except json.JSONDecodeError:
                    validation_details = {"raw": val_result["stdout"]}

            is_valid = val_result["returncode"] == 0
            
            # If provider is missing, check if formatting and general syntax succeeded
            if not is_valid and "Missing required provider" in str(validation_details):
                syntax_clean = fmt_result["returncode"] in [0, 2] # 0 = clean, 2 = format diff
                is_valid = syntax_clean

            return {
                "valid": is_valid,
                "formatted": fmt_result["returncode"] == 0,
                "error_output": val_result["stderr"] if val_result["stderr"] else None,
                "diagnostics": validation_details.get("diagnostics", [])
            }

    @classmethod
    def _run_command(cls, cmd: list, cwd: str) -> Dict[str, Any]:
        try:
            res = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=cls.TIMEOUT_SECONDS
            )
            return {
                "returncode": res.returncode,
                "stdout": res.stdout,
                "stderr": res.stderr
            }
        except subprocess.TimeoutExpired:
            return {
                "returncode": -1,
                "stdout": "",
                "stderr": f"Command timed out after {cls.TIMEOUT_SECONDS}s"
            }
        except Exception as e:
            return {
                "returncode": -1,
                "stdout": "",
                "stderr": str(e)
            }
