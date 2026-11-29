// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import { RotateCcw, X } from 'lucide-react';
import type { AttackGraphData, AttackGraphNode } from '../../types/siem';
import { translations, type Language } from '../../i18n/translations';

interface AttackGraphViewProps {
  data: AttackGraphData | null;
  onRefresh?: () => void;
  lang?: Language;
  compact?: boolean;
}

export const AttackGraphView: React.FC<AttackGraphViewProps> = ({
  data,
  onRefresh,
  lang = 'th',
  compact = false,
}) => {
  const [selectedNode, setSelectedNode] = useState<AttackGraphNode | null>(null);
  const t = translations[lang];

  const nodes = data?.nodes ?? [];
  const edges = data?.edges ?? [];

  const getNodePos = (index: number, total: number) => {
    const count = Math.max(1, total);
    const angle = (index / count) * 2 * Math.PI - Math.PI / 2;
    return {
      x: 390 + 230 * Math.cos(angle),
      y: 210 + 125 * Math.sin(angle),
    };
  };

  const getNodeColor = (type: string, risk: string) => {
    if (risk === 'Critical' || type === 'AttackerIp') return '#e05246';
    if (type === 'MitreTechnique') return '#d99b26';
    if (type === 'TargetAsset') return '#5b9bd5';
    return '#3ea87a';
  };

  return (
    <section
      data-tour="attack-graph"
      className={`dispatch-surface flex flex-col relative overflow-hidden ${
        compact ? 'h-[280px] sm:h-[352px]' : 'h-[420px] sm:h-[580px]'
      }`}
    >
      <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
          <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
            {t.graphTitle}
          </h2>
          <span className="font-tabular text-xs text-[var(--ink-muted)]">
            {nodes.length} nodes / {edges.length} edges
          </span>
        </div>

        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] text-[var(--ink-primary)] border border-[var(--border-strong)] text-xs font-medium flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5 text-[var(--accent-dispatch)]" />
            <span>{lang === 'th' ? 'รีเฟรช' : 'Refresh'}</span>
          </button>
        )}
      </div>

      <div className="flex-1 relative overflow-hidden bg-[var(--bg-well)]">
        {nodes.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center px-6">
            <p className="text-sm font-medium text-[var(--ink-secondary)]">
              {lang === 'th'
                ? 'ยังไม่มีความสัมพันธ์ของเหตุการณ์ภัยคุกคาม'
                : 'No correlated attack graph yet'}
            </p>
            <p className="text-xs text-[var(--ink-muted)] mt-1 max-w-sm">
              {lang === 'th'
                ? 'ระบบจะสร้างกราฟทันทีเมื่อได้รับเหตุการณ์จาก /api/dashboard/attack-graph'
                : 'Topology appears as soon as correlated events arrive from /api/dashboard/attack-graph'}
            </p>
          </div>
        ) : (
          <svg
            className="w-full h-full"
            viewBox="0 0 780 420"
            preserveAspectRatio="xMidYMid meet"
          >
            <defs>
              <marker
                id="arrow-crit"
                viewBox="0 0 10 10"
                refX="22"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#e05246" />
              </marker>
              <marker
                id="arrow-norm"
                viewBox="0 0 10 10"
                refX="22"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#3b424d" />
              </marker>
            </defs>

            {edges.map((edge, idx) => {
              const sIdx = nodes.findIndex((n) => n.id === edge.source);
              const tIdx = nodes.findIndex((n) => n.id === edge.target);
              const sourcePos = getNodePos(sIdx >= 0 ? sIdx : 0, nodes.length);
              const targetPos = getNodePos(tIdx >= 0 ? tIdx : 1, nodes.length);
              const isCrit = edge.severity === 'Critical';

              return (
                <g key={`edge-${idx}`}>
                  <line
                    x1={sourcePos.x}
                    y1={sourcePos.y}
                    x2={targetPos.x}
                    y2={targetPos.y}
                    stroke={isCrit ? '#e05246' : '#3b424d'}
                    strokeWidth={isCrit ? '1.5' : '1'}
                    strokeOpacity={isCrit ? '0.85' : '0.7'}
                    markerEnd={isCrit ? 'url(#arrow-crit)' : 'url(#arrow-norm)'}
                  />
                  <text
                    x={(sourcePos.x + targetPos.x) / 2}
                    y={(sourcePos.y + targetPos.y) / 2 - 6}
                    fill={isCrit ? '#e05246' : '#a1a8b3'}
                    fontSize="9"
                    fontFamily="JetBrains Mono, monospace"
                    textAnchor="middle"
                    className="select-none pointer-events-none"
                  >
                    {edge.relation}
                  </text>
                </g>
              );
            })}

            {nodes.map((node, idx) => {
              const pos = getNodePos(idx, nodes.length);
              const color = getNodeColor(node.type, node.riskLevel);
              const isSelected = selectedNode?.id === node.id;

              return (
                <g
                  key={node.id}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={() => setSelectedNode(node)}
                  className="cursor-pointer"
                >
                  <rect
                    x="-17"
                    y="-17"
                    width="34"
                    height="34"
                    rx="3"
                    fill="#1d2127"
                    stroke={isSelected ? '#d99b26' : color}
                    strokeWidth={isSelected ? '2' : '1.25'}
                  />
                  <rect x="-4" y="-4" width="8" height="8" rx="1" fill={color} />
                  <text
                    y="29"
                    fill="#edeae2"
                    fontSize="10"
                    fontWeight="600"
                    textAnchor="middle"
                    fontFamily="JetBrains Mono, monospace"
                    className="select-none"
                  >
                    {node.label.length > 20 ? node.label.substring(0, 18) + '...' : node.label}
                  </text>
                  <text
                    y="41"
                    fill={color}
                    fontSize="8.5"
                    textAnchor="middle"
                    fontFamily="JetBrains Mono, monospace"
                    className="select-none"
                  >
                    {node.value}/100 {node.riskLevel}
                  </text>
                </g>
              );
            })}
          </svg>
        )}

        {selectedNode && (
          <div className="absolute bottom-3 left-3 right-3 sm:right-auto sm:w-80 max-h-[55%] overflow-y-auto bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-[3px] p-3.5 text-xs z-20">
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-[var(--border-hairline)]">
              <span className="font-semibold text-[var(--ink-primary)] truncate">
                {selectedNode.label}
              </span>
              <button
                type="button"
                onClick={() => setSelectedNode(null)}
                aria-label="Close node detail"
                className="text-[var(--ink-secondary)] hover:text-[var(--ink-primary)] p-0.5 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <dl className="space-y-1.5 font-tabular text-[11px]">
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Node ID</dt>
                <dd className="text-[var(--ink-primary)] truncate">{selectedNode.id}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Type</dt>
                <dd className="text-[var(--accent-dispatch)]">{selectedNode.type}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--ink-muted)]">Risk</dt>
                <dd className="text-[var(--state-critical)] font-semibold">
                  {selectedNode.value}/100 ({selectedNode.riskLevel})
                </dd>
              </div>
            </dl>
          </div>
        )}
      </div>
    </section>
  );
};
