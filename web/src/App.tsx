import React, { useCallback, useEffect, useState } from 'react';
import {
  FileKey2,
  GitBranch,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  buildAllScenarios,
  runScenarioAudit,
  tamperScenarioTokenScope,
} from '@shared/scenarios';
import type { ScenarioDataset, TrustAuditResult } from '@shared/types';
import { DelegationGraph } from './components/DelegationGraph';
import { ProofTable } from './components/ProofTable';
import { HoconManifestPanel } from './components/HoconManifestPanel';

export const App: React.FC = () => {
  const [scenarios, setScenarios] = useState<ScenarioDataset[]>([]);
  const [activeId, setActiveId] = useState<string>('valid-3hop');
  const [activeScenario, setActiveScenario] = useState<ScenarioDataset | null>(null);
  const [audit, setAudit] = useState<TrustAuditResult | null>(null);
  const [selectedHopIndex, setSelectedHopIndex] = useState<number>(0);
  const [isTampered, setIsTampered] = useState<boolean>(false);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const initializeMesh = useCallback(async () => {
    setIsLoading(true);
    try {
      const built = await buildAllScenarios(Date.now());
      setScenarios(built);
      const first = built[0];
      if (first) {
        setActiveId(first.id);
        setActiveScenario(first);
        setIsTampered(false);
        const res = await runScenarioAudit(first);
        setAudit(res);
        setSelectedHopIndex(0);
      }
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void initializeMesh();
  }, [initializeMesh]);

  const handleSelectScenario = async (scenario: ScenarioDataset) => {
    setActiveId(scenario.id);
    setActiveScenario(scenario);
    setIsTampered(false);
    const res = await runScenarioAudit(scenario);
    setAudit(res);
    const firstFailed = res.edges.find((e) => !e.verified);
    setSelectedHopIndex(firstFailed ? firstFailed.hopIndex : 0);
  };

  const handleSimulateTamper = async () => {
    if (!activeScenario) return;
    const targetHop = Math.min(selectedHopIndex, activeScenario.tokens.length - 1);
    const tampered = tamperScenarioTokenScope(activeScenario, targetHop, 'admin:root_override');
    setActiveScenario(tampered);
    setIsTampered(true);
    const res = await runScenarioAudit(tampered);
    setAudit(res);
    setSelectedHopIndex(targetHop);
  };

  const handleApplyCustomAudit = (customAudit: TrustAuditResult, customScenario?: ScenarioDataset) => {
    setAudit(customAudit);
    if (customScenario) {
      setActiveScenario(customScenario);
    }
    const firstFailed = customAudit.edges.find((e) => !e.verified);
    setSelectedHopIndex(firstFailed ? firstFailed.hopIndex : 0);
  };

  const verifiedCount = audit ? audit.edges.filter((e) => e.verified).length : 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <div className="brand-mark" aria-hidden="true">
              <ShieldCheck size={18} strokeWidth={1.75} />
            </div>
            <div>
              <h1 className="brand-title">AttestWeb Studio</h1>
              <p className="brand-sub">
                Browser-native agent identity, ECDSA P-256 delegation &amp; .well-known trust verifier
              </p>
            </div>
          </div>

          <div className="topbar-actions">
            <a className="link-pill" href="./agent-manifest.json" target="_blank" rel="noreferrer">
              <FileKey2 size={16} strokeWidth={1.5} />
              .well-known/agent-manifest.json
            </a>
            <a
              className="link-pill"
              href="./attestweb_trust.network.json"
              target="_blank"
              rel="noreferrer"
            >
              <Terminal size={16} strokeWidth={1.5} />
              Neuro-SAN matrix
            </a>
            <button
              type="button"
              className="btn"
              onClick={() => void initializeMesh()}
              disabled={isLoading}
            >
              <RefreshCw size={16} strokeWidth={1.5} />
              Rotate P-256 keys
            </button>
          </div>
        </div>
      </header>

      <main className="main-container">
        {/* Scenario Trigger Strip */}
        <section aria-label="Delegation verification scenarios" className="scenario-strip">
          <div className="scenario-buttons">
            {scenarios.map((item) => {
              const isSelected = activeId === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`scenario-btn ${isSelected ? 'active' : ''}`}
                  onClick={() => void handleSelectScenario(item)}
                >
                  <div className="scenario-btn-top">
                    <span className="scenario-btn-title">{item.label}</span>
                    <span
                      className={`status-tag ${
                        item.expectedStatus === 'VERIFIED' ? 'verified' : 'rejected'
                      }`}
                    >
                      {item.expectedStatus}
                    </span>
                  </div>
                  <span className="scenario-btn-desc">{item.description}</span>
                </button>
              );
            })}
          </div>
        </section>

        {audit && activeScenario && (
          <>
            {/* Compact Metric Strip */}
            <section className="stats-row" aria-label="Trust verification summary">
              <div className="stat-card">
                <span className="stat-label">Chain verdict</span>
                <span
                  className={`stat-value ${
                    audit.overallStatus === 'VERIFIED' ? 'verified' : 'rejected'
                  }`}
                >
                  {audit.overallStatus}
                </span>
                <span className="stat-meta">
                  {isTampered
                    ? 'Unsigned hop payload tampered'
                    : audit.overallStatus === 'VERIFIED'
                      ? 'All cryptographic & policy gates passed'
                      : `${audit.rejectionSummary.length} policy/signature violation(s)`}
                </span>
              </div>

              <div className="stat-card">
                <span className="stat-label">Verified hops</span>
                <span className="stat-value tabular">{`${verifiedCount} / ${audit.chainLength}`}</span>
                <span className="stat-meta mono">{`Root: ${audit.rootDid.slice(0, 20)}...`}</span>
              </div>

              <div className="stat-card">
                <span className="stat-label">CRL &amp; Bloom filter</span>
                <span
                  className={`stat-value ${
                    audit.revocationStatus === 'CLEAN' ? 'verified' : 'rejected'
                  }`}
                >
                  {audit.revocationStatus}
                </span>
                <span className="stat-meta mono">
                  {`CRL ECDSA sig: ${audit.crlVerified ? 'verified' : 'invalid'}`}
                </span>
              </div>

              <div className="stat-card">
                <span className="stat-label">Effective leaf scopes</span>
                <span className="stat-value tabular">{audit.effectiveScopes.length}</span>
                <span className="stat-meta mono">
                  {audit.effectiveScopes.length > 0
                    ? audit.effectiveScopes.join(', ')
                    : 'Blocked (fail-closed)'}
                </span>
              </div>
            </section>

            {/* Rejection Alert Banner when blocked */}
            {audit.rejectionSummary.length > 0 && (
              <div className="alert-box" role="alert">
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600 }}>
                  <ShieldAlert size={16} strokeWidth={1.5} />
                  <span>Fail-closed delegation guard triggered</span>
                </div>
                <ul>
                  {audit.rejectionSummary.map((reason, idx) => (
                    <li key={`${idx}-${reason}`}>{reason}</li>
                  ))}
                </ul>
              </div>
            )}

            {/* Focal Point 1: Interactive Delegation Graph */}
            <section className="card">
              <div className="card-header">
                <div>
                  <div className="card-title-row">
                    <GitBranch size={16} strokeWidth={1.5} color="#0F766E" />
                    <h2 className="card-title">Delegation chain &amp; scope-attenuation graph</h2>
                  </div>
                  <p className="card-subtitle">{audit.subtitle}</p>
                </div>
                <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => void handleSimulateTamper()}
                  >
                    <ShieldAlert size={16} strokeWidth={1.5} />
                    {`Tamper Hop ${Math.min(selectedHopIndex, activeScenario.tokens.length - 1)} scope`}
                  </button>
                </div>
              </div>

              <div className="card-body">
                <DelegationGraph
                  audit={audit}
                  identities={activeScenario.identities}
                  selectedHopIndex={selectedHopIndex}
                  onSelectHop={setSelectedHopIndex}
                />
              </div>
            </section>

            {/* Focal Point 2: ECDSA Proof Table + Neuro-SAN HOCON / Manifest Panel */}
            <section className="grid-equal-split">
              <div className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">WebCrypto ECDSA &amp; attenuation proof table</h2>
                    <p className="card-subtitle">
                      Real browser crypto.subtle P-256 verification across every delegation hop
                    </p>
                  </div>
                  <span className={`status-tag ${audit.overallStatus === 'VERIFIED' ? 'verified' : 'rejected'}`}>
                    {audit.overallStatus}
                  </span>
                </div>
                <div className="card-body">
                  <ProofTable
                    edges={audit.edges}
                    identities={activeScenario.identities}
                    selectedHopIndex={selectedHopIndex}
                    onSelectHop={setSelectedHopIndex}
                  />
                </div>
              </div>

              <HoconManifestPanel
                key={`${activeScenario.id}-${audit.evaluatedAtMs}`}
                scenario={activeScenario}
                audit={audit}
                onApplyCustomAudit={handleApplyCustomAudit}
              />
            </section>
          </>
        )}
      </main>

      <footer className="footer">
        <span>AttestWeb Studio — Zero-server WebCrypto ECDSA P-256 agent trust verifier</span>
        <span className="mono">MIT License · 2026 Luu Quoc Trung (@cocvn157)</span>
      </footer>
    </div>
  );
};
