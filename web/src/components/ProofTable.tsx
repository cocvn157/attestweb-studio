import React from 'react';
import { CheckCircle2, XCircle } from 'lucide-react';
import type { AgentIdentity, DelegationEdge, HopVerificationChecks } from '@shared/types';

interface ProofTableProps {
  edges: DelegationEdge[];
  identities: AgentIdentity[];
  selectedHopIndex: number;
  onSelectHop: (hopIndex: number) => void;
}

const CHECK_LABELS: Array<{ key: keyof HopVerificationChecks; label: string }> = [
  { key: 'payloadHashValid', label: 'SHA-256 canonical payload' },
  { key: 'signatureValid', label: 'ECDSA P-256 signature' },
  { key: 'issuerKeyMatchesDid', label: 'Issuer DID:key binding' },
  { key: 'chainLinkValid', label: 'Parent-child chain link' },
  { key: 'scopeAttenuated', label: 'Strict scope attenuation' },
  { key: 'timeBounded', label: 'Active TTL window' },
  { key: 'expiryWithinParent', label: 'Expiry within parent TTL' },
  { key: 'depthWithinLimit', label: 'Max delegation depth' },
  { key: 'domainAuthorized', label: 'Audience domain policy' },
  { key: 'notRevoked', label: 'CRL & Bloom non-revoked' },
];

export const ProofTable: React.FC<ProofTableProps> = ({
  edges,
  identities,
  selectedHopIndex,
  onSelectHop,
}) => {
  const idMap = new Map(identities.map((id) => [id.did, id]));
  const activeEdge = edges.find((e) => e.hopIndex === selectedHopIndex) ?? edges[0];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="table-scroll">
        <table className="proof-table">
          <thead>
            <tr>
              <th>Hop</th>
              <th>Issuer to subject</th>
              <th>Audience domain</th>
              <th>Attenuated scopes</th>
              <th>ECDSA / Hash</th>
              <th>Policy / CRL</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {edges.map((edge) => {
              const fromName = idMap.get(edge.fromDid)?.displayName ?? 'Unknown';
              const toName = idMap.get(edge.toDid)?.displayName ?? 'Unknown';
              const cryptoOk =
                edge.checks.signatureValid &&
                edge.checks.payloadHashValid &&
                edge.checks.issuerKeyMatchesDid;
              const policyOk =
                edge.checks.scopeAttenuated &&
                edge.checks.timeBounded &&
                edge.checks.expiryWithinParent &&
                edge.checks.depthWithinLimit &&
                edge.checks.domainAuthorized &&
                edge.checks.notRevoked &&
                edge.checks.chainLinkValid;

              return (
                <tr
                  key={edge.edgeId}
                  className={activeEdge?.hopIndex === edge.hopIndex ? 'selected' : ''}
                  onClick={() => onSelectHop(edge.hopIndex)}
                >
                  <td className="mono tabular">{`#${edge.hopIndex}`}</td>
                  <td>
                    <div style={{ fontWeight: 500 }}>{`${fromName} -> ${toName}`}</div>
                    <div className="mono" style={{ fontSize: '11px', color: 'var(--ink-muted)' }}>
                      {edge.token.tokenId}
                    </div>
                  </td>
                  <td className="mono" style={{ fontSize: '12px' }}>
                    {edge.token.audienceDomain}
                  </td>
                  <td>
                    <div className="scope-list">
                      {edge.token.scopes.map((scope) => (
                        <span
                          key={scope}
                          className={`scope-chip ${edge.checks.scopeAttenuated ? '' : 'blocked'}`}
                        >
                          {scope}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    <span className={`status-tag ${cryptoOk ? 'verified' : 'rejected'}`}>
                      {cryptoOk ? 'Valid' : 'Failed'}
                    </span>
                  </td>
                  <td>
                    <span className={`status-tag ${policyOk ? 'verified' : 'rejected'}`}>
                      {policyOk ? 'Pass' : 'Blocked'}
                    </span>
                  </td>
                  <td>
                    <span className={`status-tag ${edge.verified ? 'verified' : 'rejected'}`}>
                      {edge.verified ? 'VERIFIED' : 'REJECTED'}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {activeEdge && (
        <div className="well" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '8px',
            }}
          >
            <div style={{ fontWeight: 600, fontSize: '13px' }}>
              {`Hop ${activeEdge.hopIndex} cryptographic proof (${activeEdge.token.tokenId})`}
            </div>
            <span className={`status-tag ${activeEdge.verified ? 'verified' : 'rejected'}`}>
              {activeEdge.verified ? '10/10 checks passed' : `${activeEdge.failureReasons.length} failure(s)`}
            </span>
          </div>

          <div className="hop-checks-grid">
            {CHECK_LABELS.map((item) => {
              const passed = activeEdge.checks[item.key];
              return (
                <div key={item.key} className={`check-item ${passed ? 'pass' : 'fail'}`}>
                  {passed ? (
                    <CheckCircle2 size={16} strokeWidth={1.5} color="#0F766E" />
                  ) : (
                    <XCircle size={16} strokeWidth={1.5} color="#B91C1C" />
                  )}
                  <span>{item.label}</span>
                </div>
              );
            })}
          </div>

          <div className="kv-list">
            <div className="kv-row">
              <span className="kv-key">SHA-256 payload digest</span>
              <span className="kv-val">{activeEdge.token.payloadHashHex}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">ECDSA P-256 signature (b64url)</span>
              <span className="kv-val">{activeEdge.token.signatureB64Url}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Issuer DID</span>
              <span className="kv-val">{activeEdge.fromDid}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Subject DID</span>
              <span className="kv-val">{activeEdge.toDid}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
