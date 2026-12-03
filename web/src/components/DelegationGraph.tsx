import React from 'react';
import type { AgentIdentity, DelegationEdge, TrustAuditResult } from '@shared/types';

interface DelegationGraphProps {
  audit: TrustAuditResult;
  identities: AgentIdentity[];
  selectedHopIndex: number;
  onSelectHop: (hopIndex: number) => void;
}

function shortDid(did: string): string {
  if (did.length <= 22) return did;
  return `${did.slice(0, 14)}...${did.slice(-6)}`;
}

export const DelegationGraph: React.FC<DelegationGraphProps> = ({
  audit,
  identities,
  selectedHopIndex,
  onSelectHop,
}) => {
  const idMap = new Map(identities.map((id) => [id.did, id]));
  const chainNodes: AgentIdentity[] = [];

  if (audit.edges.length > 0) {
    const firstFrom = idMap.get(audit.edges[0].fromDid);
    if (firstFrom) chainNodes.push(firstFrom);
    for (const edge of audit.edges) {
      const target = idMap.get(edge.toDid);
      if (target) chainNodes.push(target);
    }
  }

  // Layout coordinates inside 1160 x 272 viewBox
  const viewW = 1160;
  const totalSlots = Math.max(chainNodes.length + 1, 2); // +1 for CRL Seal node
  const leftPad = 16;
  const rightPad = 16;
  const nodeW = totalSlots <= 4 ? 196 : 162;
  const nodeH = 112;
  const usableW = viewW - leftPad - rightPad - nodeW;
  const stepX = totalSlots > 1 ? usableW / (totalSlots - 1) : 0;
  const nodeY = 56;

  const getNodeX = (idx: number) => Math.round(leftPad + idx * stepX);

  return (
    <div className="graph-wrap">
      <svg
        viewBox={`0 0 ${viewW} 272`}
        className="graph-svg"
        role="img"
        aria-label="Delegation chain and scope-attenuation graph"
      >
        <defs>
          <marker
            id="arrow-verified"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#0F766E" />
          </marker>
          <marker
            id="arrow-rejected"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#B91C1C" />
          </marker>
          <marker
            id="arrow-neutral"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#6C7383" />
          </marker>
        </defs>

        {/* Subtle grid rule */}
        <line x1="16" y1="24" x2={viewW - 16} y2="24" stroke="rgba(22,24,29,0.08)" strokeWidth="1" />
        <text
          x="16"
          y="16"
          fill="#6C7383"
          fontSize="12"
          fontFamily="IBM Plex Mono, monospace"
        >
          {`Chain: ${audit.chainLength} hop(s) · Click any hop badge or node to inspect proof`}
        </text>
        <text
          x={viewW - 16}
          y="16"
          textAnchor="end"
          fill={audit.overallStatus === 'VERIFIED' ? '#0F766E' : '#B91C1C'}
          fontSize="12"
          fontWeight="600"
          fontFamily="IBM Plex Mono, monospace"
        >
          {audit.overallStatus === 'VERIFIED'
            ? 'SEAL VERIFIED'
            : `REJECTED (${audit.rejectionSummary.length} violation${audit.rejectionSummary.length === 1 ? '' : 's'})`}
        </text>

        {/* Edges between agent nodes */}
        {audit.edges.map((edge: DelegationEdge, idx: number) => {
          const x1 = getNodeX(idx) + nodeW;
          const x2 = getNodeX(idx + 1);
          const midX = (x1 + x2) / 2;
          const midY = nodeY + nodeH / 2;
          const isSelected = selectedHopIndex === edge.hopIndex;
          const strokeColor = edge.verified ? '#0F766E' : '#B91C1C';
          const marker = edge.verified ? 'url(#arrow-verified)' : 'url(#arrow-rejected)';

          return (
            <g
              key={edge.edgeId}
              style={{ cursor: 'pointer' }}
              onClick={() => onSelectHop(edge.hopIndex)}
            >
              <line
                x1={x1 + 2}
                y1={midY}
                x2={x2 - 4}
                y2={midY}
                stroke={strokeColor}
                strokeWidth={isSelected ? 2.5 : 1.75}
                strokeDasharray={edge.verified ? undefined : '5 3'}
                markerEnd={marker}
              />
              {/* Clickable Hop Pill above line */}
              <rect
                x={midX - 27}
                y={midY - 30}
                width="54"
                height="20"
                rx="5"
                fill={isSelected ? strokeColor : '#FFFFFF'}
                stroke={strokeColor}
                strokeWidth="1.25"
              />
              <text
                x={midX}
                y={midY - 17}
                textAnchor="middle"
                fill={isSelected ? '#FFFFFF' : strokeColor}
                fontSize="10.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                {`Hop ${edge.hopIndex}`}
              </text>
              {/* Scope count label under line */}
              <text
                x={midX}
                y={midY + 18}
                textAnchor="middle"
                fill="#4B5160"
                fontSize="10.5"
                fontFamily="IBM Plex Mono, monospace"
              >
                {`${edge.token.scopes.length} scope${edge.token.scopes.length === 1 ? '' : 's'}`}
              </text>
            </g>
          );
        })}

        {/* Final Edge to CRL Verification Node */}
        {chainNodes.length > 0 && (() => {
          const lastIdx = chainNodes.length - 1;
          const x1 = getNodeX(lastIdx) + nodeW;
          const x2 = getNodeX(chainNodes.length);
          const midY = nodeY + nodeH / 2;
          const crlOk = audit.revocationStatus === 'CLEAN' && audit.crlVerified;
          const color = crlOk ? '#0F766E' : '#B91C1C';
          return (
            <g>
              <line
                x1={x1 + 2}
                y1={midY}
                x2={x2 - 4}
                y2={midY}
                stroke={color}
                strokeWidth="1.75"
                strokeDasharray={crlOk ? undefined : '5 3'}
                markerEnd={crlOk ? 'url(#arrow-verified)' : 'url(#arrow-rejected)'}
              />
              <text
                x={(x1 + x2) / 2}
                y={midY - 10}
                textAnchor="middle"
                fill={color}
                fontSize="10.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                CRL
              </text>
            </g>
          );
        })()}

        {/* Agent Nodes */}
        {chainNodes.map((node, idx) => {
          const x = getNodeX(idx);
          const incomingEdge = idx > 0 ? audit.edges[idx - 1] : null;
          const isActive = incomingEdge ? incomingEdge.hopIndex === selectedHopIndex : selectedHopIndex === 0;
          const nodeStatusOk = incomingEdge ? incomingEdge.verified : true;
          const borderColor = isActive
            ? nodeStatusOk
              ? '#0F766E'
              : '#B91C1C'
            : nodeStatusOk
              ? 'rgba(22,24,29,0.16)'
              : '#B91C1C';
          const badgeFill = nodeStatusOk ? 'rgba(15,118,110,0.09)' : 'rgba(185,28,28,0.09)';
          const badgeInk = nodeStatusOk ? '#0F766E' : '#B91C1C';
          const hopTarget = incomingEdge ? incomingEdge.hopIndex : 0;

          return (
            <g
              key={node.did}
              style={{ cursor: 'pointer' }}
              onClick={() => onSelectHop(hopTarget)}
            >
              <rect
                x={x}
                y={nodeY}
                width={nodeW}
                height={nodeH}
                rx="10"
                fill="#FFFFFF"
                stroke={borderColor}
                strokeWidth={isActive ? 2 : 1}
              />
              <rect
                x={x + 12}
                y={nodeY + 12}
                width={nodeW - 24}
                height="20"
                rx="4"
                fill={badgeFill}
              />
              <text
                x={x + 18}
                y={nodeY + 25}
                fill={badgeInk}
                fontSize="10.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                {node.role}
              </text>
              <text
                x={x + 12}
                y={nodeY + 50}
                fill="#16181D"
                fontSize="12"
                fontWeight="600"
                fontFamily="IBM Plex Sans, sans-serif"
              >
                {node.displayName.length > 24
                  ? `${node.displayName.slice(0, 22)}...`
                  : node.displayName}
              </text>
              <text
                x={x + 12}
                y={nodeY + 69}
                fill="#4B5160"
                fontSize="10.5"
                fontFamily="IBM Plex Mono, monospace"
              >
                {node.domain.length > 22 ? `${node.domain.slice(0, 20)}...` : node.domain}
              </text>
              <text
                x={x + 12}
                y={nodeY + 89}
                fill="#6C7383"
                fontSize="10"
                fontFamily="IBM Plex Mono, monospace"
              >
                {shortDid(node.did)}
              </text>
            </g>
          );
        })}

        {/* Final CRL / Revocation Check Seal Node */}
        {(() => {
          const x = getNodeX(chainNodes.length);
          const clean = audit.revocationStatus === 'CLEAN' && audit.crlVerified;
          const border = clean ? '#0F766E' : '#B91C1C';
          const bg = clean ? 'rgba(15,118,110,0.06)' : 'rgba(185,28,28,0.08)';
          return (
            <g>
              <rect
                x={x}
                y={nodeY}
                width={nodeW}
                height={nodeH}
                rx="10"
                fill={bg}
                stroke={border}
                strokeWidth="1.5"
              />
              <text
                x={x + 12}
                y={nodeY + 26}
                fill={border}
                fontSize="10.5"
                fontWeight="600"
                fontFamily="IBM Plex Mono, monospace"
              >
                Revocation check
              </text>
              <text
                x={x + 12}
                y={nodeY + 52}
                fill="#16181D"
                fontSize="13"
                fontWeight="600"
                fontFamily="IBM Plex Sans, sans-serif"
              >
                {clean ? 'CRL & Bloom clean' : 'Revoked certificate'}
              </text>
              <text
                x={x + 12}
                y={nodeY + 72}
                fill="#4B5160"
                fontSize="10.5"
                fontFamily="IBM Plex Mono, monospace"
              >
                {`CRL sig: ${audit.crlVerified ? 'valid' : 'invalid'}`}
              </text>
              <text
                x={x + 12}
                y={nodeY + 90}
                fill="#6C7383"
                fontSize="10.5"
                fontFamily="IBM Plex Mono, monospace"
              >
                {`256-bit FNV Bloom`}
              </text>
            </g>
          );
        })()}

        {/* Bottom Attenuation Summary Strip */}
        <rect
          x="16"
          y="198"
          width={viewW - 32}
          height="54"
          rx="8"
          fill="#EEF0F4"
          stroke="rgba(22,24,29,0.08)"
        />
        <text
          x="32"
          y="219"
          fill="#4B5160"
          fontSize="12"
          fontWeight="600"
          fontFamily="IBM Plex Sans, sans-serif"
        >
          Effective attenuated leaf scopes
        </text>
        <text
          x="32"
          y="239"
          fill={audit.effectiveScopes.length > 0 ? '#0F766E' : '#B91C1C'}
          fontSize="12"
          fontWeight="500"
          fontFamily="IBM Plex Mono, monospace"
        >
          {audit.effectiveScopes.length > 0
            ? audit.effectiveScopes.join('  ·  ')
            : 'Zero effective scopes — delegation chain failed cryptographic or policy checks'}
        </text>
      </svg>
    </div>
  );
};
