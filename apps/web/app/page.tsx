'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import {
  Shield,
  Terminal,
  Sparkles,
  GitBranch,
  FileDiff,
  History,
  ArrowRight,
  Play,
  CheckCircle2,
  AlertTriangle,
  Cpu,
  Layers,
  Lock,
  Activity,
  Zap,
  Code2,
} from 'lucide-react';

const GITHUB_REPO_URL = 'https://github.com/YOUR_GITHUB_USERNAME/cloudsec-ai';

const TYPEWRITER_PHRASES = [
  'Remediate with AI.',
  'Map Blast Radius.',
  'Ship Hardened IaC.',
  'Eliminate Drift.',
];

interface DockFeature {
  id: number;
  code: string;
  title: string;
  subtitle: string;
  icon: React.ElementType;
  badge: string;
}

const DOCK_FEATURES: DockFeature[] = [
  {
    id: 0,
    code: '01',
    title: 'IaC Static Scan',
    subtitle: 'Checkov + Policy Guardrails',
    icon: Shield,
    badge: 'STATIC ANALYSIS',
  },
  {
    id: 1,
    code: '02',
    title: 'AI Remediation',
    subtitle: 'Root-cause & HCL patches',
    icon: Sparkles,
    badge: 'AI ENGINE',
  },
  {
    id: 2,
    code: '03',
    title: 'Blast Radius',
    subtitle: 'Terraform dependency graph',
    icon: GitBranch,
    badge: 'TOPOLOGY GRAPH',
  },
  {
    id: 3,
    code: '04',
    title: 'Diff Inspector',
    subtitle: 'Verified syntax before merge',
    icon: FileDiff,
    badge: 'PATCH DIFF',
  },
  {
    id: 4,
    code: '05',
    title: 'Audit Replay',
    subtitle: 'Persistent scan history',
    icon: History,
    badge: 'AUDIT LOGS',
  },
];

const STACK_ITEMS = [
  { name: 'FastAPI', role: 'Async Scan Orchestrator', icon: Zap },
  { name: 'Checkov + OPA', role: 'Static Policy Guardrails', icon: Shield },
  { name: 'Terraform HCL', role: 'Syntax & Graph Parser', icon: Code2 },
  { name: 'AI Remediator', role: 'Verified Patch Synthesis', icon: Cpu },
  { name: 'Next.js 15', role: 'Real-Time Command UI', icon: Layers },
];

function GitHubIcon({ className = 'w-4 h-4' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
      <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
    </svg>
  );
}

export default function CloudSecAILandingPage() {
  const [activeTab, setActiveTab] = useState<number>(0);
  const [isPaused, setIsPaused] = useState<boolean>(false);

  // Typewriter state
  const [phraseIdx, setPhraseIdx] = useState<number>(0);
  const [displayText, setDisplayText] = useState<string>('');
  const [isDeleting, setIsDeleting] = useState<boolean>(false);

  // Interactive live demo state
  const [demoRunning, setDemoRunning] = useState<boolean>(false);
  const [demoStep, setDemoStep] = useState<number>(0);

  useEffect(() => {
    const currentPhrase = TYPEWRITER_PHRASES[phraseIdx];
    const speed = isDeleting ? 40 : 75;

    const timer = setTimeout(() => {
      if (!isDeleting && displayText === currentPhrase) {
        setTimeout(() => setIsDeleting(true), 1600);
        return;
      }
      if (isDeleting && displayText === '') {
        setIsDeleting(false);
        setPhraseIdx((prev) => (prev + 1) % TYPEWRITER_PHRASES.length);
        return;
      }
      const nextText = isDeleting
        ? currentPhrase.slice(0, displayText.length - 1)
        : currentPhrase.slice(0, displayText.length + 1);
      setDisplayText(nextText);
    }, speed);

    return () => clearTimeout(timer);
  }, [displayText, isDeleting, phraseIdx]);

  // Auto-cycle dock every 6s unless hovered or demo running
  useEffect(() => {
    if (isPaused || demoRunning) return;
    const interval = setInterval(() => {
      setActiveTab((prev) => (prev + 1) % DOCK_FEATURES.length);
    }, 6000);
    return () => clearInterval(interval);
  }, [isPaused, demoRunning]);

  const runLiveDemo = useCallback(() => {
    if (demoRunning) return;
    setDemoRunning(true);
    setDemoStep(1);
    setActiveTab(0);

    setTimeout(() => {
      setDemoStep(2);
      setActiveTab(1);
    }, 1100);

    setTimeout(() => {
      setDemoStep(3);
      setActiveTab(3);
    }, 2300);

    setTimeout(() => {
      setDemoRunning(false);
    }, 4000);
  }, [demoRunning]);

  return (
    <div className="min-h-screen bg-[#050810] text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200 overflow-x-hidden relative">
      {/* Ambient Background Glows & Subtle Grid */}
      <div className="pointer-events-none fixed inset-0 z-0">
        <div
          className="absolute inset-0 opacity-[0.07]"
          style={{
            backgroundImage:
              'linear-gradient(to right, #38bdf8 1px, transparent 1px), linear-gradient(to bottom, #38bdf8 1px, transparent 1px)',
            backgroundSize: '48px 48px',
          }}
        />
        <div className="absolute -top-40 -left-32 h-[520px] w-[520px] rounded-full bg-cyan-500/15 blur-[130px]" />
        <div className="absolute top-1/4 -right-32 h-[480px] w-[480px] rounded-full bg-indigo-600/15 blur-[140px]" />
        <div className="absolute bottom-0 left-1/3 h-[360px] w-[560px] rounded-full bg-teal-500/10 blur-[140px]" />
      </div>

      {/* Floating Pill Navbar */}
      <header className="relative z-20 mx-auto max-w-7xl px-4 sm:px-6 pt-5">
        <nav className="flex items-center justify-between rounded-full border border-white/10 bg-[#0b1120]/75 px-4 sm:px-6 py-3 backdrop-blur-xl shadow-[0_8px_32px_rgba(0,0,0,0.45)]">
          <div className="flex items-center gap-3">
            <Link href="/" className="flex items-center gap-2.5 group">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 shadow-[0_0_20px_rgba(34,211,238,0.45)] group-hover:scale-105 transition-transform">
                <Shield className="h-5 w-5 text-slate-950" strokeWidth={2.5} />
              </div>
              <span className="text-lg font-bold tracking-tight text-white">
                CloudSec<span className="text-cyan-400">AI</span>
              </span>
            </Link>
            <span className="hidden sm:inline-flex items-center rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-mono font-medium text-cyan-300">
              V1.0-STABLE
            </span>
          </div>

          <div className="hidden md:flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-3 py-1 text-xs font-mono text-emerald-300">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
            </span>
            CORE ENGINE ONLINE
          </div>

          <div className="flex items-center gap-2.5 sm:gap-3">
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/5 px-3.5 py-2 text-xs sm:text-sm font-medium text-slate-200 hover:bg-white/10 hover:border-white/20 transition"
            >
              <GitHubIcon className="h-4 w-4" />
              <span className="hidden sm:inline">GitHub</span>
            </a>
            <Link
              href="/scanner"
              className="inline-flex items-center gap-1.5 rounded-full bg-gradient-to-r from-cyan-400 to-teal-400 px-4 sm:px-5 py-2 text-xs sm:text-sm font-semibold text-slate-950 shadow-[0_0_25px_rgba(34,211,238,0.4)] hover:brightness-110 transition"
            >
              Launch Scanner
              <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        </nav>
      </header>

      {/* Hero Section */}
      <main className="relative z-10 mx-auto max-w-7xl px-4 sm:px-6 pt-12 sm:pt-16 pb-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-8 items-center">
          {/* Left Hero Column */}
          <div className="lg:col-span-6 space-y-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/25 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-mono uppercase tracking-wider text-cyan-300">
              <Activity className="h-3.5 w-3.5" />
              Autonomous DevSecOps Platform
            </div>

            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.08] text-white">
              Secure Your Cloud.
              <br />
              <span className="bg-gradient-to-r from-cyan-300 via-teal-300 to-blue-400 bg-clip-text text-transparent">
                {displayText}
              </span>
              <span className="inline-block w-[3px] h-[0.9em] ml-1 align-middle bg-cyan-400 animate-pulse" />
            </h1>

            <p className="text-base sm:text-lg text-slate-300 leading-relaxed max-w-xl">
              Detect Terraform misconfigurations, analyze{' '}
              <span className="text-cyan-300 font-medium">dependency blast radius</span>, and
              synthesize{' '}
              <span className="text-teal-300 font-medium">syntax-verified HCL patches</span>{' '}
              automatically before infrastructure ever reaches production.
            </p>

            {/* Primary CTA Row */}
            <div className="flex flex-wrap items-center gap-3.5 pt-2">
              <Link
                href="/scanner"
                className="inline-flex items-center gap-2 rounded-full bg-gradient-to-r from-cyan-400 to-teal-400 px-6 py-3.5 text-sm sm:text-base font-bold text-slate-950 shadow-[0_0_30px_rgba(34,211,238,0.4)] hover:scale-[1.02] transition"
              >
                Launch Live Scanner
                <ArrowRight className="h-4 w-4" />
              </Link>

              <button
                type="button"
                onClick={runLiveDemo}
                disabled={demoRunning}
                className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-5 py-3.5 text-sm sm:text-base font-medium text-white backdrop-blur-md hover:bg-white/10 hover:border-cyan-400/40 disabled:opacity-60 transition cursor-pointer"
              >
                <Play className="h-4 w-4 text-cyan-400 fill-cyan-400" />
                {demoRunning ? 'Running Live Audit...' : 'Run Quick Live Audit Demo'}
              </button>
            </div>

            {/* Secondary Quick Pill */}
            <div className="flex flex-wrap items-center gap-4 pt-1 text-xs font-mono text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                Zero-config Terraform HCL
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-cyan-400" />
                Checkov + Custom Guardrails
              </span>
            </div>
          </div>

          {/* Right Hero Column: Interactive 5-Mode Command Deck */}
          <div
            className="lg:col-span-6"
            onMouseEnter={() => setIsPaused(true)}
            onMouseLeave={() => setIsPaused(false)}
          >
            <div className="rounded-2xl border border-white/15 bg-[#0a101f]/90 backdrop-blur-2xl shadow-[0_24px_80px_rgba(0,0,0,0.65)] overflow-hidden">
              {/* Window Chrome */}
              <div className="flex items-center justify-between border-b border-white/10 bg-white/[0.03] px-4 py-3">
                <div className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-full bg-rose-500/80" />
                  <span className="h-3 w-3 rounded-full bg-amber-400/80" />
                  <span className="h-3 w-3 rounded-full bg-emerald-400/80" />
                  <span className="ml-2 text-xs font-mono text-slate-400">
                    cloudsec-engine — {DOCK_FEATURES[activeTab].badge}
                  </span>
                </div>
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-mono text-cyan-300">
                  {demoRunning ? `LIVE DEMO • STEP ${demoStep}/3` : `MODE 0${activeTab + 1}/05`}
                </span>
              </div>

              {/* Command Deck Body */}
              <div className="p-5 min-h-[340px] flex flex-col justify-between font-mono text-xs sm:text-sm">
                {activeTab === 0 && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between text-slate-400">
                      <span className="flex items-center gap-2 text-cyan-300">
                        <Terminal className="h-4 w-4" /> main.tf — Static Policy Scan
                      </span>
                      <span className="text-rose-400 font-semibold">2 CRITICAL FOUND</span>
                    </div>
                    <pre className="rounded-xl bg-black/50 border border-white/10 p-4 text-xs leading-relaxed overflow-x-auto text-slate-300">
                      <code>
{`resource "aws_security_group" "prod_ssh" {
  name = "allow_all_ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  `}<span className="text-rose-400 font-bold"># ⚠ CKV_AWS_24: World-open SSH</span>{`
  }
}`}
                      </code>
                    </pre>
                    <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 flex items-start gap-3">
                      <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
                      <div>
                        <p className="text-rose-200 font-semibold text-xs">
                          CKV_AWS_24 • Unrestricted Ingress on Port 22
                        </p>
                        <p className="text-rose-200/75 text-xs mt-0.5">
                          Exposes EC2 compute instances to brute-force attacks from any IPv4 host.
                        </p>
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === 1 && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-teal-300">
                        <Sparkles className="h-4 w-4" /> AI Root-Cause & Remediation
                      </span>
                      <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 text-[11px] text-emerald-300">
                        HCL SYNTAX VERIFIED
                      </span>
                    </div>
                    <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-3.5 text-xs text-slate-200 leading-relaxed">
                      <span className="text-cyan-300 font-semibold">Root Cause: </span>
                      Security group ingress permits <code className="text-rose-300">0.0.0.0/0</code>{' '}
                      on administrative port 22. Restrict CIDR to internal corporate bastion range
                      or migrate to AWS Systems Manager Session Manager.
                    </div>
                    <pre className="rounded-xl bg-black/50 border border-emerald-500/25 p-4 text-xs leading-relaxed overflow-x-auto text-emerald-200">
                      <code>
{`  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.10.0/24"] # Hardened internal bastion CIDR
  }`}
                      </code>
                    </pre>
                  </div>
                )}

                {activeTab === 2 && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-cyan-300">
                        <GitBranch className="h-4 w-4" /> Topology & Blast Radius Graph
                      </span>
                      <span className="text-amber-300 text-xs">BLAST RADIUS: 3 RESOURCES</span>
                    </div>
                    <div className="rounded-xl bg-black/50 border border-white/10 p-5 flex flex-col items-center justify-center gap-4">
                      <div className="rounded-lg border border-rose-500/50 bg-rose-500/15 px-3.5 py-2 text-xs text-rose-200">
                        aws_security_group.prod_ssh (CRITICAL)
                      </div>
                      <div className="h-6 w-px bg-gradient-to-b from-rose-400 to-cyan-400" />
                      <div className="grid grid-cols-2 gap-3 w-full max-w-md">
                        <div className="rounded-lg border border-cyan-500/35 bg-cyan-500/10 p-2.5 text-center text-[11px] text-cyan-200">
                          aws_instance.api_node
                        </div>
                        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-center text-[11px] text-amber-200">
                          aws_db_instance.orders
                        </div>
                      </div>
                    </div>
                    <p className="text-xs text-slate-400">
                      Graph traversal suppresses false positives when attached controls (e.g., S3
                      Public Access Block) already mitigate exposure.
                    </p>
                  </div>
                )}

                {activeTab === 3 && (
                  <div className="space-y-4">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-cyan-300">
                        <FileDiff className="h-4 w-4" /> Side-by-Side Patch Diff
                      </span>
                      <span className="text-emerald-300 text-xs">READY TO APPLY</span>
                    </div>
                    <div className="rounded-xl bg-black/60 border border-white/10 p-4 text-xs space-y-1.5 overflow-x-auto">
                      <div className="text-slate-400">  ingress {'{'}</div>
                      <div className="text-slate-400">    from_port   = 22</div>
                      <div className="rounded bg-rose-500/20 text-rose-200 px-2 py-0.5">
                        -   cidr_blocks = [&quot;0.0.0.0/0&quot;]
                      </div>
                      <div className="rounded bg-emerald-500/20 text-emerald-200 px-2 py-0.5">
                        +   cidr_blocks = [&quot;10.0.10.0/24&quot;]
                      </div>
                      <div className="text-slate-400">  {'}'}</div>
                    </div>
                    <div className="flex items-center justify-between rounded-xl border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200">
                      <span>terraform fmt &amp; validate passed</span>
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    </div>
                  </div>
                )}

                {activeTab === 4 && (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-cyan-300">
                        <History className="h-4 w-4" /> Persistent Audit Runs
                      </span>
                      <span className="text-slate-400 text-xs">SQLITE / API SYNC</span>
                    </div>
                    {[
                      { name: 'Production-VPC-Audit', issues: '0 ISSUES', ok: true, time: 'Just now' },
                      { name: 'EKS-Cluster-Hardening', issues: '3 HIGH', ok: false, time: '14m ago' },
                      { name: 'S3-DataLake-Policy', issues: '1 CRITICAL', ok: false, time: '1h ago' },
                    ].map((run) => (
                      <div
                        key={run.name}
                        className="flex items-center justify-between rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3"
                      >
                        <div>
                          <p className="text-slate-100 font-semibold text-xs">{run.name}</p>
                          <p className="text-slate-400 text-[11px]">{run.time}</p>
                        </div>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                            run.ok
                              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                              : 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                          }`}
                        >
                          {run.issues}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Deck Footer Bar */}
                <div className="mt-5 pt-3 border-t border-white/10 flex items-center justify-between text-[11px] text-slate-400">
                  <span>Click any card below to inspect capability</span>
                  <Link
                    href="/scanner"
                    className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1"
                  >
                    Open Full Workspace <ArrowRight className="h-3 w-3" />
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* 5-Card Glassmorphic Feature Dock (Inspired by cinematic bottom bar) */}
        <section
          className="mt-14"
          onMouseEnter={() => setIsPaused(true)}
          onMouseLeave={() => setIsPaused(false)}
        >
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2.5 text-xs sm:text-sm text-slate-300">
              <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-xs text-cyan-300">
                0{activeTab + 1}/05
              </span>
              <span>Everything you need to audit and harden cloud infrastructure.</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
            {DOCK_FEATURES.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`group text-left rounded-2xl border p-4 transition-all duration-300 backdrop-blur-xl cursor-pointer ${
                    isActive
                      ? 'border-cyan-400/60 bg-cyan-500/10 shadow-[0_0_30px_rgba(34,211,238,0.18)] -translate-y-0.5'
                      : 'border-white/10 bg-[#0b1120]/70 hover:border-white/25 hover:bg-white/[0.06]'
                  }`}
                >
                  <div className="flex items-center justify-between mb-3">
                    <span
                      className={`rounded-md px-2 py-0.5 font-mono text-[11px] ${
                        isActive
                          ? 'bg-cyan-400/20 text-cyan-300'
                          : 'bg-white/5 text-slate-400'
                      }`}
                    >
                      {item.code}
                    </span>
                    <div
                      className={`flex h-8 w-8 items-center justify-center rounded-lg border ${
                        isActive
                          ? 'border-cyan-400/40 bg-cyan-400/15 text-cyan-300'
                          : 'border-white/10 bg-white/5 text-slate-400 group-hover:text-slate-200'
                      }`}
                    >
                      <Icon className="h-4 w-4" />
                    </div>
                  </div>
                  <h3 className="text-sm font-semibold text-white">{item.title}</h3>
                  <p className="mt-1 text-xs text-slate-400">{item.subtitle}</p>
                </button>
              );
            })}
          </div>
        </section>

        {/* Under the Hood: Engineering Stack Strip */}
        <section className="mt-20">
          <div className="text-center mb-8">
            <p className="text-xs font-mono uppercase tracking-widest text-cyan-400">
              Engineered for Production DevSecOps
            </p>
            <h2 className="mt-2 text-2xl sm:text-3xl font-bold text-white">
              Under the Hood
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            {STACK_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.name}
                  className="rounded-2xl border border-white/10 bg-[#0b1120]/60 p-5 backdrop-blur-md hover:border-cyan-400/30 transition"
                >
                  <Icon className="h-5 w-5 text-cyan-400 mb-3" />
                  <h3 className="text-sm font-bold text-white">{item.name}</h3>
                  <p className="mt-1 text-xs text-slate-400">{item.role}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Footer CTA Card */}
        <section className="mt-20">
          <div className="rounded-3xl border border-cyan-500/25 bg-gradient-to-r from-[#0b1528] via-[#0d1c33] to-[#081726] p-8 sm:p-10 flex flex-col md:flex-row items-start md:items-center justify-between gap-6 shadow-[0_20px_70px_rgba(0,0,0,0.5)]">
            <div>
              <h2 className="text-2xl sm:text-3xl font-bold text-white">
                Ready to audit your Terraform stack?
              </h2>
              <p className="mt-2 text-sm sm:text-base text-slate-300 max-w-xl">
                Paste any AWS HCL configuration and get instant misconfiguration detection,
                topology mapping, and AI-verified patches.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/scanner"
                className="inline-flex items-center gap-2 rounded-full bg-gradient-to-r from-cyan-400 to-teal-400 px-6 py-3 text-sm font-bold text-slate-950 shadow-[0_0_25px_rgba(34,211,238,0.4)] hover:brightness-110 transition"
              >
                Open Scanner
                <ArrowRight className="h-4 w-4" />
              </Link>
              <a
                href={GITHUB_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-5 py-3 text-sm font-medium text-white hover:bg-white/10 transition"
              >
                <GitHubIcon className="h-4 w-4" />
                View Source
              </a>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
