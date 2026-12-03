import React, { useState } from 'react';
import { Check, Copy, Download, Play } from 'lucide-react';
import { formatAuditMarkdownReport, verifyCustomScenarioJson } from '@shared/scenarios';
import type { ScenarioDataset, TrustAuditResult } from '@shared/types';

interface HoconManifestPanelProps {
  scenario: ScenarioDataset;
  audit: TrustAuditResult;
  onApplyCustomAudit: (audit: TrustAuditResult, rawScenario?: ScenarioDataset) => void;
}

type PanelTab = 'hocon' | 'manifest' | 'verifier';

export const HoconManifestPanel: React.FC<HoconManifestPanelProps> = ({
  scenario,
  audit,
  onApplyCustomAudit,
}) => {
  const [tab, setTab] = useState<PanelTab>('hocon');
  const [copied, setCopied] = useState(false);
  const [customInput, setCustomInput] = useState<string>(() => JSON.stringify(scenario, null, 2));
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const activeText =
    tab === 'hocon'
      ? audit.hoconTrustBlock
      : tab === 'manifest'
        ? JSON.stringify(audit.manifestSummary, null, 2)
        : customInput;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleLoadActiveIntoVerifier = () => {
    setCustomInput(JSON.stringify(scenario, null, 2));
    setVerifyError(null);
  };

  const handleVerifyCustom = async () => {
    setVerifyError(null);
    const res = await verifyCustomScenarioJson(customInput);
    if (!res.ok || !res.audit) {
      setVerifyError(res.error ?? 'Verification failed');
      return;
    }
    try {
      const parsed = JSON.parse(customInput) as ScenarioDataset;
      onApplyCustomAudit(res.audit, parsed);
    } catch {
      onApplyCustomAudit(res.audit);
    }
  };

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Policy compiler &amp; manifest verifier</h2>
          <p className="card-subtitle">
            Neuro-SAN .hocon trust matrix, .well-known manifest, and client-side JSON audit
          </p>
        </div>
        <div className="tabs-bar" role="tablist" aria-label="Policy output views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'hocon'}
            className={`tab-btn ${tab === 'hocon' ? 'active' : ''}`}
            onClick={() => setTab('hocon')}
          >
            Neuro-SAN .hocon
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'manifest'}
            className={`tab-btn ${tab === 'manifest' ? 'active' : ''}`}
            onClick={() => setTab('manifest')}
          >
            agent-manifest.json
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'verifier'}
            className={`tab-btn ${tab === 'verifier' ? 'active' : ''}`}
            onClick={() => setTab('verifier')}
          >
            JSON verifier
          </button>
        </div>
      </div>

      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
        {tab !== 'verifier' ? (
          <pre className="code-block">{activeText}</pre>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <textarea
              className="json-editor"
              value={customInput}
              onChange={(e) => setCustomInput(e.target.value)}
              aria-label="Custom delegation bundle JSON"
              spellCheck={false}
            />
            {verifyError && <div className="alert-box">{verifyError}</div>}
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-primary" onClick={handleVerifyCustom}>
                <Play size={16} strokeWidth={1.5} />
                Verify JSON in browser
              </button>
              <button type="button" className="btn" onClick={handleLoadActiveIntoVerifier}>
                Load active scenario JSON
              </button>
            </div>
          </div>
        )}

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" className="btn" onClick={handleCopy}>
            {copied ? <Check size={16} strokeWidth={1.5} /> : <Copy size={16} strokeWidth={1.5} />}
            {copied ? 'Copied' : 'Copy'}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() =>
              downloadFile(
                `${audit.scenarioId}.trust.hocon`,
                audit.hoconTrustBlock,
                'text/plain;charset=utf-8',
              )
            }
          >
            <Download size={16} strokeWidth={1.5} />
            Export .hocon
          </button>
          <button
            type="button"
            className="btn"
            onClick={() =>
              downloadFile(
                `${audit.scenarioId}-audit.md`,
                formatAuditMarkdownReport(audit),
                'text/markdown;charset=utf-8',
              )
            }
          >
            <Download size={16} strokeWidth={1.5} />
            Export audit .md
          </button>
          <button
            type="button"
            className="btn"
            onClick={() =>
              downloadFile(
                `${audit.scenarioId}-bundle.json`,
                JSON.stringify(scenario, null, 2),
                'application/json;charset=utf-8',
              )
            }
          >
            <Download size={16} strokeWidth={1.5} />
            Export bundle .json
          </button>
        </div>
      </div>
    </div>
  );
};
