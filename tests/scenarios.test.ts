import { describe, expect, it } from 'vitest';
import {
  buildAllScenarios,
  formatAuditMarkdownReport,
  runScenarioAudit,
  tamperScenarioTokenScope,
  verifyCustomScenarioJson,
} from '../shared/scenarios';

describe('AttestWeb Studio 4 Core Trust Scenarios', () => {
  it('builds 4 distinct scenarios with real ECDSA P-256 keys', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    expect(scenarios).toHaveLength(4);
    expect(scenarios.map((s) => s.id)).toEqual([
      'valid-3hop',
      'privilege-escalation',
      'revoked-leaf',
      'expired-domain',
    ]);
  });

  it('verifies Scenario 1 (Valid 3-Hop Cross-Domain Agent Delegation) as VERIFIED', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const audit = await runScenarioAudit(valid);
    expect(audit.overallStatus).toBe('VERIFIED');
    expect(audit.chainLength).toBe(3);
    expect(audit.revocationStatus).toBe('CLEAN');
    expect(audit.crlVerified).toBe(true);
    expect(audit.rejectionSummary).toHaveLength(0);
    expect(audit.edges.every((e) => e.verified)).toBe(true);
    expect(audit.effectiveScopes).toEqual(['read:analytics.summary', 'neurosan:crm.lookup']);
  });

  it('rejects Scenario 2 (Privilege Escalation Attack) on Hop 1 and Hop 2', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    const escalation = scenarios.find((s) => s.id === 'privilege-escalation')!;
    const audit = await runScenarioAudit(escalation);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[0].verified).toBe(true);
    expect(audit.edges[1].verified).toBe(false);
    expect(audit.edges[1].checks.signatureValid).toBe(true); // legitimately signed by rogue orchestrator
    expect(audit.edges[1].checks.scopeAttenuated).toBe(false); // blocked by attenuation!
    expect(audit.effectiveScopes).toEqual([]);
    expect(audit.rejectionSummary.some((r) => r.includes('write:billing.payout'))).toBe(true);
  });

  it('blocks Scenario 3 (Revoked Leaf Agent Certificate) via CRL & Bloom check', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    const revoked = scenarios.find((s) => s.id === 'revoked-leaf')!;
    const audit = await runScenarioAudit(revoked);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.revocationStatus).toBe('REVOKED');
    expect(audit.crlVerified).toBe(true);
    expect(audit.edges[0].verified).toBe(true);
    expect(audit.edges[1].checks.notRevoked).toBe(false);
    expect(audit.edges[2].checks.notRevoked).toBe(false);
    expect(audit.edges[2].checks.signatureValid).toBe(true);
    expect(audit.edges[2].checks.scopeAttenuated).toBe(true);
  });

  it('guards Scenario 4 (Expired Token & Domain Mismatch) on Hop 1', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    const expired = scenarios.find((s) => s.id === 'expired-domain')!;
    const audit = await runScenarioAudit(expired);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[0].verified).toBe(true);
    expect(audit.edges[1].verified).toBe(false);
    expect(audit.edges[1].checks.timeBounded).toBe(false);
    expect(audit.edges[1].checks.domainAuthorized).toBe(false);
  });

  it('produces valid Neuro-SAN HOCON trust block for verified scenario', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const audit = await runScenarioAudit(valid);
    expect(audit.hoconTrustBlock).toContain('peer_trust_matrix');
    expect(audit.hoconTrustBlock).toContain('neuro_san_orchestrator');
    expect(audit.hoconTrustBlock).toContain('crm_specialist_tool');
    expect(audit.hoconTrustBlock).toContain('browser_edge_verifier');
  });

  it('omits unauthorized scopes in HOCON peer matrix for rejected scenario', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    const escalation = scenarios.find((s) => s.id === 'privilege-escalation')!;
    const audit = await runScenarioAudit(escalation);
    expect(audit.hoconTrustBlock).not.toContain('write:billing.payout');
    expect(audit.hoconTrustBlock).not.toContain('admin:keys');
  });
});

describe('Tamper Simulator, Custom JSON Verifier & Markdown Export', () => {
  it('tamperScenarioTokenScope breaks payloadHashValid and signatureValid', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const tampered = tamperScenarioTokenScope(valid, 1, 'admin:root_override');
    const audit = await runScenarioAudit(tampered);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[1].checks.payloadHashValid).toBe(false);
    expect(audit.edges[1].checks.signatureValid).toBe(false);
    expect(audit.edges[1].checks.scopeAttenuated).toBe(false);
  });

  it('verifyCustomScenarioJson verifies serialized scenario JSON cleanly', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const res = await verifyCustomScenarioJson(JSON.stringify(valid));
    expect(res.ok).toBe(true);
    expect(res.audit?.overallStatus).toBe('VERIFIED');
    expect(res.audit?.chainLength).toBe(3);
  });

  it('verifyCustomScenarioJson returns clean error for malformed JSON', async () => {
    const res = await verifyCustomScenarioJson('{not-valid-json');
    expect(res.ok).toBe(false);
    expect(res.error).toBeTruthy();
  });

  it('verifyCustomScenarioJson returns clean error when required fields are missing', async () => {
    const res = await verifyCustomScenarioJson(JSON.stringify({ id: 'incomplete' }));
    expect(res.ok).toBe(false);
    expect(res.error).toContain('identities[]');
  });

  it('formatAuditMarkdownReport outputs structured Markdown summary and table', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const audit = await runScenarioAudit(valid);
    const md = formatAuditMarkdownReport(audit);
    expect(md).toContain('# AttestWeb Studio');
    expect(md).toContain('**VERIFIED**');
    expect(md).toContain('| Hop | Token ID |');
    expect(md).toContain('```hocon');
  });

  it('formatAuditMarkdownReport includes Rejection Findings section on failed chains', async () => {
    const scenarios = await buildAllScenarios(1_796_268_927_000);
    const revoked = scenarios.find((s) => s.id === 'revoked-leaf')!;
    const audit = await runScenarioAudit(revoked);
    const md = formatAuditMarkdownReport(audit);
    expect(md).toContain('**REJECTED**');
    expect(md).toContain('## Rejection Findings');
  });

  it('verifies untrusted root authority rejection when trustedRootDid does not match Hop 0 issuer', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const spoofedRoot = {
      ...valid,
      trustedRootDid: valid.identities[2].did, // specialist DID instead of root
    };
    const audit = await runScenarioAudit(spoofedRoot);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[0].checks.chainLinkValid).toBe(false);
  });

  it('verifies issuerKeyMatchesDid fails if DID is altered in identity directory', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const alteredIdentities = valid.identities.map((id, idx) =>
      idx === 0 ? { ...id, fingerprintSha256: '0'.repeat(64) } : id,
    );
    const audit = await runScenarioAudit({ ...valid, identities: alteredIdentities });
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[0].checks.issuerKeyMatchesDid).toBe(false);
  });

  it('rejects chain when Hop 1 parentTokenId does not match Hop 0 tokenId', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const brokenLink = {
      ...valid,
      tokens: valid.tokens.map((t, i) => (i === 1 ? { ...t, parentTokenId: 'wrong-parent-id' } : t)),
    };
    const audit = await runScenarioAudit(brokenLink);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[1].checks.chainLinkValid).toBe(false);
  });

  it('rejects chain when Hop 1 issuedAtMs precedes Hop 0 issuedAtMs', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const backdated = {
      ...valid,
      tokens: valid.tokens.map((t, i) =>
        i === 1 ? { ...t, issuedAtMs: valid.tokens[0].issuedAtMs - 10_000 } : t,
      ),
    };
    const audit = await runScenarioAudit(backdated);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[1].checks.expiryWithinParent).toBe(false);
  });

  it('rejects chain when Hop 0 hopIndex is non-zero', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const badIndex = {
      ...valid,
      tokens: valid.tokens.map((t, i) => (i === 0 ? { ...t, hopIndex: 1 } : t)),
    };
    const audit = await runScenarioAudit(badIndex);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[0].checks.depthWithinLimit).toBe(false);
  });

  it('allows domain policy when allowedDomains array is empty while subject domain matches', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const openDomains = {
      ...valid,
      manifest: {
        ...valid.manifest,
        delegationPolicy: {
          ...valid.manifest.delegationPolicy,
          allowedDomains: [],
        },
      },
    };
    const audit = await runScenarioAudit(openDomains);
    expect(audit.overallStatus).toBe('VERIFIED');
  });

  it('rejects when audienceDomain is removed from manifest allowedDomains', async () => {
    const [valid] = await buildAllScenarios(1_796_268_927_000);
    const restricted = {
      ...valid,
      manifest: {
        ...valid.manifest,
        delegationPolicy: {
          ...valid.manifest.delegationPolicy,
          allowedDomains: ['trust.attestweb.dev', 'orchestrator.attestweb.dev'],
        },
      },
    };
    const audit = await runScenarioAudit(restricted);
    expect(audit.overallStatus).toBe('REJECTED');
    expect(audit.edges[1].checks.domainAuthorized).toBe(false);
  });
});
