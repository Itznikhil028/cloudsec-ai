"use client";

import React, { useState } from "react";
import { Server, ShieldCheck, Database, Network, Box, ArrowRight } from "lucide-react";

export interface GraphNode {
  id: string;
  type: string;
  name: string;
  file_path?: string;
  dependencies: string[];
}

export interface TopologyData {
  total_nodes: number;
  nodes: GraphNode[];
  adjacency_list: Record<string, string[]>;
}

export default function TopologyGraph({
  topology,
  blastRadiusMap = {}
}: {
  topology?: TopologyData | null;
  blastRadiusMap?: Record<string, number>;
}) {
  const [selectedNode, setSelectedNode] = useState<string | null>(null);

  if (!topology || !topology.nodes || topology.nodes.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center p-8 bg-[#0B0F17]/60 border border-zinc-800/80 rounded-xl text-zinc-500">
        <Network className="w-8 h-8 mb-2 text-zinc-600 animate-pulse" />
        <p className="text-xs">No infrastructure graph nodes detected. Run a scan to generate topology.</p>
      </div>
    );
  }

  const getNodeIcon = (type: string) => {
    if (type.includes("s3")) return <Database className="w-4 h-4 text-amber-400" />;
    if (type.includes("security_group") || type.includes("access_block"))
      return <ShieldCheck className="w-4 h-4 text-emerald-400" />;
    if (type.includes("instance") || type.includes("ec2"))
      return <Server className="w-4 h-4 text-cyan-400" />;
    return <Box className="w-4 h-4 text-indigo-400" />;
  };

  return (
    <div className="bg-[#0D121D]/90 border border-zinc-800/80 rounded-xl p-5 shadow-sm space-y-4">
      <div className="flex items-center justify-between border-b border-zinc-800/80 pb-3">
        <div className="flex items-center gap-2">
          <Network className="w-4 h-4 text-cyan-400" />
          <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">
            AST Infrastructure Graph & Dependency Map
          </h3>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono text-zinc-400">
          <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-300">
            {topology.total_nodes} Nodes
          </span>
          <span className="px-2 py-0.5 rounded bg-cyan-950/40 text-cyan-400 border border-cyan-800/40">
            HCL2 AST Engine
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {topology.nodes.map((node) => {
          const isSelected = selectedNode === node.id;
          const downstreamDeps = topology.adjacency_list[node.id] || [];
          const blastScore = blastRadiusMap[node.id] ?? 0;

          return (
            <div
              key={node.id}
              onClick={() => setSelectedNode(isSelected ? null : node.id)}
              className={`p-3.5 rounded-lg border transition-all cursor-pointer ${
                isSelected
                  ? "bg-cyan-950/20 border-cyan-500/80 shadow-[0_0_12px_rgba(6,182,212,0.15)]"
                  : "bg-[#0B0F17]/80 border-zinc-800 hover:border-zinc-700"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <div className="p-1.5 rounded-md bg-zinc-900 border border-zinc-800">
                    {getNodeIcon(node.type)}
                  </div>
                  <div>
                    <div className="text-xs font-bold text-zinc-200 truncate max-w-[170px]" title={node.name}>
                      {node.name}
                    </div>
                    <div className="text-[10px] text-zinc-500 font-mono truncate max-w-[170px]" title={node.type}>
                      {node.type}
                    </div>
                  </div>
                </div>
                {blastScore > 0 && (
                  <span
                    className="text-[9px] px-1.5 py-0.5 rounded font-mono font-semibold bg-rose-950/60 text-rose-300 border border-rose-800/50"
                    title="Blast radius: attached dependencies"
                  >
                    BR: {blastScore}
                  </span>
                )}
              </div>

              <div className="mt-2.5 pt-2 border-t border-zinc-800/60 flex items-center justify-between text-[10px] text-zinc-400">
                <span className="truncate max-w-[120px]" title={node.file_path || "main.tf"}>
                  {node.file_path || "main.tf"}
                </span>
                <span className="font-mono text-zinc-500">
                  {node.dependencies.length > 0 ? `${node.dependencies.length} deps` : "root"}
                </span>
              </div>

              {isSelected && downstreamDeps.length > 0 && (
                <div className="mt-3 pt-2 border-t border-cyan-800/30 text-[10px] space-y-1">
                  <span className="text-cyan-400 font-semibold flex items-center gap-1">
                    <ArrowRight className="w-3 h-3" /> Downstream Edges:
                  </span>
                  <div className="space-y-0.5 pl-2 font-mono text-zinc-300">
                    {downstreamDeps.map((dep) => (
                      <div key={dep} className="truncate">• {dep}</div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
