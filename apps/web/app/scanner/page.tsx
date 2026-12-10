"use client";

import { useState, useEffect } from "react";
import {
  ShieldAlert, ShieldCheck, Terminal, Code, Wrench,
  Sparkles, Download, FileJson, GitCompare,
  History, X, AlertTriangle, Shield, Copy, Check,
  Layers, Zap, Network, CheckCircle
} from "lucide-react";
import { diffLines, Change } from "diff";
import TopologyGraph, { TopologyData } from "./TopologyGraph";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

interface Finding {
  id: string;
  rule_id: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  file_path: string;
  line_number: number;
  description: string;
  ai_root_cause: string;
  ai_suggested_patch: string;
  patch_verified?: boolean;
  blast_radius?: number;
}

interface SyntaxValidation {
  valid: boolean;
  formatted: boolean;
  diagnostics: Array<{
    severity: string;
    summary: string;
    detail: string;
    file?: string;
  }>;
}

interface ScanResult {
  id: string;
  project_id: string;
  status: string;
  total_findings: number;
  syntax_validation?: SyntaxValidation | null;
  topology?: TopologyData | null;
  findings: Finding[];
  error_message?: string | null;
}

interface HistoryItem {
  id: string;
  project_id: string;
  status: string;
  total_findings: number;
  created_at: string;
  raw_iac_code?: string;
  findings?: Finding[];
  topology?: TopologyData | null;
  syntax_validation?: any;
}

const DEFAULT_IAC = `resource "aws_s3_bucket" "prod_storage" {
  bucket = "company-sensitive-data-bucket"
}

resource "aws_s3_bucket_public_access_block" "pab" {
  bucket = aws_s3_bucket.prod_storage.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "allow_ssh" {
  name        = "allow-public-ssh"
  description = "Security group for public SSH access"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`;

export default function Home() {
  const [iacCode, setIacCode] = useState<string>(DEFAULT_IAC);
  const [originalIac, setOriginalIac] = useState<string>(DEFAULT_IAC);
  const [loading, setLoading] = useState<boolean>(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [viewMode, setViewMode] = useState<"editor" | "diff" | "topology">("editor");
  const [remediatingAll, setRemediatingAll] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);

  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyList, setHistoryList] = useState<HistoryItem[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const fetchHistory = async () => {
    setLoadingHistory(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/scans/history`);
      if (res.ok) {
        const data = await res.json();
        setHistoryList(data);
      }
    } catch (err) {
      console.error("Failed to load history:", err);
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  useEffect(() => {
    if (historyOpen) fetchHistory();
  }, [historyOpen]);

  const pollScanStatus = async (scanId: string): Promise<ScanResult | null> => {
    const maxAttempts = 30;
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 1200));
      const res = await fetch(`${API_BASE}/api/v1/scans/status/${scanId}`);
      if (!res.ok) continue;
      const data: ScanResult = await res.json();
      if (data.status === "COMPLETED" || data.status === "FAILED") {
        return data;
      }
    }
    return null;
  };

  const runScan = async (codeToScan: string) => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/v1/scans/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_name: "Web_Interactive_Audit",
          raw_iac_code: codeToScan,
        }),
      });

      if (!res.ok) throw new Error("Failed to submit scan");
      const initial: ScanResult = await res.json();

      if (initial.status === "COMPLETED") {
        setScanResult(initial);
      } else {
        const completed = await pollScanStatus(initial.id);
        setScanResult(completed || initial);
      }
      fetchHistory();
    } catch (err) {
      console.error(err);
      alert("Scanner API unavailable. Ensure cloudsec-ai API is active on " + API_BASE);
    } finally {
      setLoading(false);
    }
  };

  const applySinglePatch = (currentCode: string, finding: Finding): string => {
    let updatedCode = currentCode;
    const patch = finding.ai_suggested_patch;
    if (!patch) return currentCode;

    if (finding.rule_id === "CKV_AWS_24") {
      const insecureIngressPattern = /ingress\s*\{[^}]*from_port\s*=\s*22[^}]*cidr_blocks\s*=\s*\["0\.0\.0\.0\/0"\][^}]*\}/;
      if (insecureIngressPattern.test(updatedCode)) {
        updatedCode = updatedCode.replace(insecureIngressPattern, patch.trim());
      } else {
        updatedCode = `${updatedCode}\n\n${patch}`;
      }
    } else {
      updatedCode = `${updatedCode.trim()}\n\n${patch}\n`;
    }
    return updatedCode;
  };

  const handleApplyPatch = async (finding: Finding) => {
    const updated = applySinglePatch(iacCode, finding);
    setIacCode(updated);
    await runScan(updated);
  };

  const handleAutoRemediateAll = async () => {
    if (!scanResult || scanResult.findings.length === 0) return;
    setRemediatingAll(true);

    let hardenedCode = iacCode;
    for (const finding of scanResult.findings) {
      if (finding.ai_suggested_patch) {
        hardenedCode = applySinglePatch(hardenedCode, finding);
      }
    }

    setIacCode(hardenedCode);
    setViewMode("diff");
    await runScan(hardenedCode);
    setRemediatingAll(false);
  };

  const handleCopyCode = () => {
    navigator.clipboard.writeText(iacCode);
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  const handleDownloadHcl = () => {
    const blob = new Blob([iacCode], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "hardened-main.tf";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportJsonReport = () => {
    if (!scanResult) return;
    const reportPayload = {
      audit_meta: {
        engine: "CloudSecAI Core Guard v1.0",
        timestamp: new Date().toISOString(),
        status: scanResult.status,
        total_violations: scanResult.total_findings,
      },
      audit_findings: scanResult.findings,
      topology: scanResult.topology,
      syntax_validation: scanResult.syntax_validation,
      remediated_hcl_snapshot: iacCode,
    };

    const blob = new Blob([JSON.stringify(reportPayload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cloudsec-audit-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const loadPastRun = (item: HistoryItem) => {
    setScanResult({
      id: item.id,
      project_id: item.project_id,
      status: item.status,
      total_findings: item.total_findings,
      findings: item.findings || [],
      topology: item.topology,
      syntax_validation: item.syntax_validation,
    });

    if (item.raw_iac_code) {
      setIacCode(item.raw_iac_code);
      setOriginalIac(item.raw_iac_code);
    }

    setHistoryOpen(false);
  };

  const diffResult: Change[] = diffLines(originalIac, iacCode);

  const criticalCount = scanResult?.findings.filter((f) => f.severity === "CRITICAL").length || 0;
  const highCount = scanResult?.findings.filter((f) => f.severity === "HIGH").length || 0;
  const mediumCount = scanResult?.findings.filter((f) => f.severity === "MEDIUM").length || 0;
  const blastRadiusMap: Record<string, number> = {};
  scanResult?.findings.forEach((f) => {
    if (f.blast_radius && f.rule_id) {
      blastRadiusMap[f.rule_id] = f.blast_radius;
    }
  });

  return (
    <main className="min-h-screen bg-[#080B11] text-zinc-200 flex flex-col font-mono selection:bg-cyan-500/20 selection:text-cyan-300">
      <header className="relative z-10 border-b border-zinc-800/80 bg-[#0B0F17]/80 backdrop-blur-xl px-6 py-3.5">
        <div className="max-w-[1400px] mx-auto flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="relative">
              <div className="p-2.5 rounded-xl bg-gradient-to-b from-cyan-500/20 to-blue-600/10 border border-cyan-500/30">
                <Shield className="w-5 h-5 text-cyan-400" />
              </div>
              <span className="absolute -bottom-1 -right-1 w-2.5 h-2.5 bg-emerald-400 rounded-full ring-2 ring-[#0B0F17]"></span>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white font-sans">
                  CloudSec<span className="text-cyan-400">AI</span>
                </span>
                <span className="text-[10px] uppercase font-semibold px-2 py-0.5 rounded-md bg-zinc-800 text-zinc-400 border border-zinc-700 font-mono">
                  v1.0-STABLE
                </span>
              </div>
              <p className="text-[11px] text-zinc-500 font-sans">
                Autonomous IaC Posture, AST Graph & Remediation Engine
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5 font-sans">
            <button
              onClick={() => setHistoryOpen(true)}
              className="bg-zinc-900/90 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 text-xs px-3.5 py-1.5 rounded-lg flex items-center gap-2 transition-all cursor-pointer shadow-sm"
            >
              <History className="w-3.5 h-3.5 text-cyan-400" />
              Audit Runs ({historyList.length})
            </button>
            <button
              onClick={handleDownloadHcl}
              className="bg-zinc-900/90 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 text-xs px-3.5 py-1.5 rounded-lg flex items-center gap-2 transition-all cursor-pointer shadow-sm"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              Export .tf
            </button>
            {scanResult && (
              <button
                onClick={handleExportJsonReport}
                className="bg-zinc-900/90 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 text-xs px-3.5 py-1.5 rounded-lg flex items-center gap-2 transition-all cursor-pointer shadow-sm"
              >
                <FileJson className="w-3.5 h-3.5 text-emerald-400" />
                Report JSON
              </button>
            )}
            <div className="h-4 w-px bg-zinc-800 mx-1"></div>
            <div className="flex items-center gap-2 bg-emerald-950/30 border border-emerald-500/20 px-3 py-1 rounded-lg text-[11px] text-emerald-400 font-mono">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
              CORE ONLINE ({API_BASE.replace(/^https?:\/\//, "")})
            </div>
          </div>
        </div>
      </header>

      <div className="relative z-10 max-w-[1400px] mx-auto w-full p-6 space-y-6 flex-1">
        {/* Metric Cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-sans">
          <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-[11px] uppercase tracking-wider text-zinc-400 font-medium">Total Misconfigurations</span>
              <Layers className="w-4 h-4 text-zinc-500" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-extrabold text-white font-mono">{scanResult ? scanResult.total_findings : 0}</span>
              <span className="text-xs text-zinc-500">active alerts</span>
            </div>
          </div>

          <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-[11px] uppercase tracking-wider text-rose-400 font-medium">Critical / High</span>
              <ShieldAlert className="w-4 h-4 text-rose-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-extrabold text-rose-400 font-mono">{criticalCount + highCount}</span>
              <span className="text-xs text-rose-500/70">blocking merge</span>
            </div>
          </div>

          <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-[11px] uppercase tracking-wider text-amber-400 font-medium">Medium / Low</span>
              <Wrench className="w-4 h-4 text-amber-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-extrabold text-amber-400 font-mono">{mediumCount}</span>
              <span className="text-xs text-amber-500/70">warnings</span>
            </div>
          </div>

          <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-[11px] uppercase tracking-wider text-cyan-400 font-medium">Topology AST Nodes</span>
              <Network className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-extrabold text-cyan-400 font-mono">
                {scanResult?.topology?.total_nodes || 0}
              </span>
              <span className="text-xs text-cyan-500/70">resources mapped</span>
            </div>
          </div>
        </div>

        {/* Subprocess Validation Banner */}
        {scanResult?.syntax_validation && (
          <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-4 font-sans flex items-center justify-between">
            <div className="flex items-center gap-3">
              {scanResult.syntax_validation.valid ? (
                <CheckCircle className="w-5 h-5 text-emerald-400" />
              ) : (
                <AlertTriangle className="w-5 h-5 text-amber-400" />
              )}
              <div>
                <div className="text-xs font-bold text-zinc-200">
                  Subprocess Sandbox Diagnostics:{" "}
                  <span className={scanResult.syntax_validation.valid ? "text-emerald-400" : "text-amber-400"}>
                    {scanResult.syntax_validation.valid ? "HCL VALIDATED" : "VALIDATION NOTICES"}
                  </span>
                </div>
                <div className="text-[11px] text-zinc-400">
                  terraform fmt: {scanResult.syntax_validation.formatted ? "canonical format" : "reformatted"}
                  {scanResult.syntax_validation.diagnostics.length > 0 &&
                    ` • ${scanResult.syntax_validation.diagnostics.length} subprocess notices`}
                </div>
              </div>
            </div>
            <span className="text-[10px] font-mono px-2 py-1 rounded bg-zinc-800 text-zinc-300">
              Ephemeral Subprocess Gate
            </span>
          </div>
        )}

        {/* View Mode Switcher */}
        <div className="flex items-center gap-2 border-b border-zinc-800/80 pb-3 font-sans">
          <button
            onClick={() => setViewMode("editor")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-2 transition-all ${
              viewMode === "editor"
                ? "bg-cyan-950/60 text-cyan-300 border border-cyan-800/60"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Code className="w-3.5 h-3.5" /> Source Editor
          </button>
          <button
            onClick={() => setViewMode("diff")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-2 transition-all ${
              viewMode === "diff"
                ? "bg-cyan-950/60 text-cyan-300 border border-cyan-800/60"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <GitCompare className="w-3.5 h-3.5" /> Diff Inspector
          </button>
          <button
            onClick={() => setViewMode("topology")}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-2 transition-all ${
              viewMode === "topology"
                ? "bg-cyan-950/60 text-cyan-300 border border-cyan-800/60"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <Network className="w-3.5 h-3.5" /> AST Topology ({scanResult?.topology?.total_nodes || 0})
          </button>
        </div>

        {viewMode === "topology" && (
          <TopologyGraph
            topology={scanResult?.topology}
            blastRadiusMap={blastRadiusMap}
          />
        )}

        {viewMode === "diff" && (
          <div className="bg-[#0B0F17]/90 border border-zinc-800/80 rounded-xl p-4 font-mono text-xs overflow-x-auto space-y-1">
            {diffResult.map((part, index) => {
              const color = part.added
                ? "bg-emerald-950/40 text-emerald-300 border-l-2 border-emerald-500 pl-2"
                : part.removed
                ? "bg-rose-950/40 text-rose-300 border-l-2 border-rose-500 pl-2 line-through opacity-70"
                : "text-zinc-400 pl-2";
              return (
                <div key={index} className={`${color} whitespace-pre-wrap py-0.5`}>
                  {part.value}
                </div>
              );
            })}
          </div>
        )}

        {viewMode === "editor" && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl overflow-hidden flex flex-col shadow-sm">
              <div className="px-4 py-3 border-b border-zinc-800/80 bg-[#0B0F17]/60 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span className="text-xs font-bold text-zinc-300">main.tf</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleCopyCode}
                    className="p-1.5 hover:bg-zinc-800 rounded text-zinc-400 hover:text-zinc-200"
                    title="Copy Code"
                  >
                    {copiedCode ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                  <button
                    onClick={() => runScan(iacCode)}
                    disabled={loading}
                    className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-3 py-1 rounded text-xs flex items-center gap-1.5 transition-all cursor-pointer disabled:opacity-50"
                  >
                    <Zap className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
                    {loading ? "Scanning Engine..." : "Trigger AI Audit"}
                  </button>
                </div>
              </div>
              <textarea
                value={iacCode}
                onChange={(e) => setIacCode(e.target.value)}
                className="w-full h-[520px] bg-transparent p-4 font-mono text-xs text-zinc-200 focus:outline-none resize-none leading-relaxed"
                spellCheck={false}
              />
            </div>

            <div className="space-y-4">
              <div className="flex items-center justify-between pb-2 border-b border-zinc-800/80">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400" />
                  <h2 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
                    Security Findings & Remediation ({scanResult?.findings.length || 0})
                  </h2>
                </div>
                {scanResult && scanResult.findings.length > 0 && (
                  <button
                    onClick={handleAutoRemediateAll}
                    disabled={remediatingAll}
                    className="bg-emerald-600 hover:bg-emerald-500 text-white font-sans text-xs px-3 py-1.5 rounded-lg flex items-center gap-1.5 font-semibold transition-all cursor-pointer disabled:opacity-50"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    Auto-Remediate All
                  </button>
                )}
              </div>

              {!scanResult || scanResult.findings.length === 0 ? (
                <div className="p-8 text-center bg-[#0D121D]/40 border border-zinc-800/80 rounded-xl space-y-2">
                  <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto" />
                  <p className="text-xs font-medium text-zinc-300">Zero active security violations</p>
                  <p className="text-[11px] text-zinc-500 font-sans">
                    Infrastructure conforms to all baseline compliance checks.
                  </p>
                </div>
              ) : (
                <div className="space-y-3 max-h-[520px] overflow-y-auto pr-1">
                  {scanResult.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="p-4 rounded-xl bg-[#0D121D]/90 border border-zinc-800/80 space-y-3 hover:border-zinc-700/80 transition-all"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <span
                              className={`text-[9px] font-bold px-1.5 py-0.5 rounded ${
                                finding.severity === "CRITICAL" || finding.severity === "HIGH"
                                  ? "bg-rose-950/80 text-rose-400 border border-rose-800/60"
                                  : "bg-amber-950/80 text-amber-400 border border-amber-800/60"
                              }`}
                            >
                              {finding.severity}
                            </span>
                            <span className="text-[10px] font-mono text-zinc-500">
                              {finding.rule_id}
                            </span>
                          </div>
                          <h4 className="text-xs font-bold text-zinc-200 mt-1">{finding.title}</h4>
                        </div>

                        <div className="flex items-center gap-1.5">
                          {finding.patch_verified && (
                            <span
                              className="text-[9px] px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-400 border border-emerald-800/50"
                              title="Verified by Terraform Validator Gate"
                            >
                              Verified Patch
                            </span>
                          )}
                          {finding.blast_radius !== undefined && finding.blast_radius > 0 && (
                            <span
                              className="text-[9px] px-2 py-0.5 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800/50"
                              title="Impact blast radius"
                            >
                              Radius: {finding.blast_radius}
                            </span>
                          )}
                        </div>
                      </div>

                      <p className="text-[11px] text-zinc-400 font-sans leading-relaxed">
                        {finding.description}
                      </p>

                      {finding.ai_root_cause && (
                        <div className="p-2.5 rounded-lg bg-zinc-900/60 border border-zinc-800/60 text-[11px] font-sans text-zinc-300">
                          <span className="font-semibold text-cyan-400">Root Cause:</span> {finding.ai_root_cause}
                        </div>
                      )}

                      {finding.ai_suggested_patch && (
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-[10px] text-zinc-500">
                            <span>Suggested Terraform Patch</span>
                            <button
                              onClick={() => handleApplyPatch(finding)}
                              className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-semibold cursor-pointer"
                            >
                              <Wrench className="w-3 h-3" /> Apply Patch
                            </button>
                          </div>
                          <pre className="p-2.5 rounded-lg bg-[#080B11] border border-zinc-800/80 text-[10px] font-mono text-emerald-300 overflow-x-auto whitespace-pre">
                            {finding.ai_suggested_patch}
                          </pre>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {historyOpen && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm">
          <div className="w-full max-w-md bg-[#0D121D] border-l border-zinc-800 p-6 flex flex-col space-y-4">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-200">Audit History (SQLite)</h3>
              </div>
              <button
                onClick={() => setHistoryOpen(false)}
                className="p-1 hover:bg-zinc-800 rounded text-zinc-400 hover:text-zinc-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto space-y-2">
              {loadingHistory ? (
                <p className="text-xs text-zinc-500">Loading audit records...</p>
              ) : historyList.length === 0 ? (
                <p className="text-xs text-zinc-500">No past audit runs recorded.</p>
              ) : (
                historyList.map((item) => (
                  <div
                    key={item.id}
                    onClick={() => loadPastRun(item)}
                    className="p-3 rounded-lg bg-[#0B0F17] border border-zinc-800/80 hover:border-cyan-500/50 cursor-pointer transition-all space-y-1"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-zinc-300 truncate max-w-[200px]">
                        {item.project_id || "Scan Run"}
                      </span>
                      <span
                        className={`text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded ${
                          item.status === "COMPLETED"
                            ? "bg-emerald-950/60 text-emerald-400"
                            : "bg-amber-950/60 text-amber-400"
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-[10px] text-zinc-500 font-mono">
                      <span>Violations: {item.total_findings}</span>
                      <span>{item.id.slice(0, 8)}...</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
