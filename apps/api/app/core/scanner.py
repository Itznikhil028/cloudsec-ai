import json
import tempfile
import subprocess
import os
from typing import List, Dict, Any

class IaCScanner:
    TIMEOUT_SECONDS = 30

    @classmethod
    def scan_directory(cls, dir_path: str) -> List[Dict[str, Any]]:
        findings = []
        cmd = [
            'checkov',
            '-d', dir_path,
            '--framework', 'terraform',
            '-o', 'json',
            '--compact',
            '--quiet'
        ]

        try:
            process = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=cls.TIMEOUT_SECONDS
            )
        except subprocess.TimeoutExpired:
            return [{
                'rule_id': 'TIMEOUT_ERROR',
                'title': 'Scanner Timeout',
                'severity': 'CRITICAL',
                'file_path': 'directory_scan',
                'line_number': 1,
                'description': f'Static analysis exceeded {cls.TIMEOUT_SECONDS} seconds limit.',
                'raw_metadata': {}
            }]

        if not process.stdout:
            return findings

        try:
            data = json.loads(process.stdout)
            # Checkov can return a list if multiple frameworks/checks run, or a single dict
            check_runs = data if isinstance(data, list) else [data]

            for run in check_runs:
                results = run.get('results', {}) if isinstance(run, dict) else {}
                failed_checks = results.get('failed_checks', [])

                for check in failed_checks:
                    rel_path = check.get('file_path', 'main.tf')
                    # Strip leading slashes to keep paths clean
                    clean_path = rel_path.lstrip('/')

                    findings.append({
                        'rule_id': check.get('check_id', 'UNKNOWN'),
                        'title': check.get('check_name', 'Security Misconfiguration'),
                        'severity': cls._map_severity(check.get('severity')),
                        'file_path': clean_path,
                        'line_number': check.get('file_line_range', [1])[0] if check.get('file_line_range') else 1,
                        'description': check.get('guideline') or check.get('check_name'),
                        'raw_metadata': {
                            'resource': check.get('resource'),
                            'evaluations': check.get('evaluations')
                        }
                    })
        except json.JSONDecodeError:
            pass

        return findings

    @classmethod
    def scan_terraform_string(cls, iac_code: str) -> List[Dict[str, Any]]:
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = os.path.join(temp_dir, 'main.tf')
            with open(file_path, 'w') as f:
                f.write(iac_code)
            return cls.scan_directory(temp_dir)

    @staticmethod
    def _map_severity(sev: Any) -> str:
        if not sev:
            return 'MEDIUM'
        s = str(sev).upper()
        if 'CRIT' in s: return 'CRITICAL'
        if 'HIGH' in s: return 'HIGH'
        if 'LOW' in s: return 'LOW'
        if 'INFO' in s: return 'INFO'
        return 'MEDIUM'
