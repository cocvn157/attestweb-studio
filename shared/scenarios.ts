import {
  generateAgentKeyPair,
  signAgentManifest,
  signCapabilityToken,
  signRevocationList,
  verifyDelegationChain,
} from './cryptoAttest';
import type {
  AgentKeyBundle,
  AgentManifestDocument,
  CapabilityToken,
  ScenarioDataset,
  TrustAuditResult,
} from './types';

interface MeshAuthorities {
  root: AgentKeyBundle;
  orchestrator: AgentKeyBundle;
  specialist: AgentKeyBundle;
  verifier: AgentKeyBundle;
}

async function createMeshAuthorities(): Promise<MeshAuthorities> {
  const [root, orchestrator, specialist, verifier] = await Promise.all([
    generateAgentKeyPair({
      displayName: 'Root Org Authority',
      domain: 'trust.attestweb.dev',
      role: 'root-authority',
    }),
    generateAgentKeyPair({
      displayName: 'Neuro-SAN Orchestrator',
      domain: 'orchestrator.attestweb.dev',
      role: 'orchestrator',
    }),
    generateAgentKeyPair({
      displayName: 'CRM Specialist Tool',
      domain: 'crm-tool.partner-mesh.io',
      role: 'specialist',
    }),
    generateAgentKeyPair({
      displayName: 'Browser Edge Verifier',
      domain: 'edge-verifier.client.local',
      role: 'verifier',
    }),
  ]);
  return { root, orchestrator, specialist, verifier };
}

async function buildBaseManifest(
  authorities: MeshAuthorities,
  allowedDomains: string[],
): Promise<AgentManifestDocument> {
  return signAgentManifest(
    {
      schemaVersion: '1.0.0',
      agentDid: authorities.orchestrator.identity.did,
      name: 'AttestWeb Reference Trust Mesh',
      domain: 'orchestrator.attestweb.dev',
      trustAnchorDid: authorities.root.identity.did,
      publicKeyJwk: authorities.orchestrator.identity.publicKeyJwk,
      fingerprintSha256: authorities.orchestrator.identity.fingerprintSha256,
      supportedCapabilities: [
        'read:crm.accounts',
        'read:analytics.summary',
        'neurosan:crm.lookup',
      ],
      neurosanNetworkRef: 'attestweb_trust.network.hocon',
      delegationPolicy: {
        maxDepth: 3,
        requireAttenuation: true,
        requireCrlCheck: true,
        signatureAlgorithm: 'ECDSA-P256-SHA256',
        allowedDomains,
      },
      crlEndpoint: 'https://cocvn157.github.io/attestweb-studio/agent-manifest.json#crl',
    },
    authorities.root.privateKey,
  );
}

export async function buildAllScenarios(nowMs = Date.now()): Promise<ScenarioDataset[]> {
  const auth = await createMeshAuthorities();
  const baseDomains = [
    'trust.attestweb.dev',
    'orchestrator.attestweb.dev',
    'crm-tool.partner-mesh.io',
    'edge-verifier.client.local',
  ];
  const manifest = await buildBaseManifest(auth, baseDomains);
  const cleanCrl = await signRevocationList(
    {
      crlId: 'crl-2026-12-01',
      issuerDid: auth.root.identity.did,
      updatedAt: new Date(nowMs).toISOString(),
      revokedTokenIds: [],
      revokedDids: [],
      bloomBitSize: 256,
    },
    auth.root.privateKey,
  );

  // Scenario 1: Valid 3-Hop Cross-Domain Agent Delegation
  const s1Hop0 = await signCapabilityToken(
    {
      tokenId: 'cap-root-orch-001',
      issuerDid: auth.root.identity.did,
      subjectDid: auth.orchestrator.identity.did,
      audienceDomain: 'orchestrator.attestweb.dev',
      scopes: ['read:crm.accounts', 'read:analytics', 'neurosan:crm.*'],
      issuedAtMs: nowMs - 60_000,
      expiresAtMs: nowMs + 86_400_000,
      maxDepth: 3,
      hopIndex: 0,
      parentTokenId: null,
      nonce: 'n-valid-001',
    },
    auth.root.privateKey,
  );
  const s1Hop1 = await signCapabilityToken(
    {
      tokenId: 'cap-orch-spec-002',
      issuerDid: auth.orchestrator.identity.did,
      subjectDid: auth.specialist.identity.did,
      audienceDomain: 'crm-tool.partner-mesh.io',
      scopes: ['read:crm.accounts', 'read:analytics.summary', 'neurosan:crm.lookup'],
      issuedAtMs: nowMs - 30_000,
      expiresAtMs: nowMs + 14_400_000,
      maxDepth: 2,
      hopIndex: 1,
      parentTokenId: s1Hop0.tokenId,
      nonce: 'n-valid-002',
    },
    auth.orchestrator.privateKey,
  );
  const s1Hop2 = await signCapabilityToken(
    {
      tokenId: 'cap-spec-edge-003',
      issuerDid: auth.specialist.identity.did,
      subjectDid: auth.verifier.identity.did,
      audienceDomain: 'edge-verifier.client.local',
      scopes: ['read:analytics.summary', 'neurosan:crm.lookup'],
      issuedAtMs: nowMs - 10_000,
      expiresAtMs: nowMs + 3_600_000,
      maxDepth: 2,
      hopIndex: 2,
      parentTokenId: s1Hop1.tokenId,
      nonce: 'n-valid-003',
    },
    auth.specialist.privateKey,
  );

  // Scenario 2: Privilege Escalation Attack Rejected
  const s2Hop0 = await signCapabilityToken(
    {
      tokenId: 'cap-esc-root-001',
      issuerDid: auth.root.identity.did,
      subjectDid: auth.orchestrator.identity.did,
      audienceDomain: 'orchestrator.attestweb.dev',
      scopes: ['read:crm.accounts', 'read:analytics'],
      issuedAtMs: nowMs - 60_000,
      expiresAtMs: nowMs + 86_400_000,
      maxDepth: 3,
      hopIndex: 0,
      parentTokenId: null,
      nonce: 'n-esc-001',
    },
    auth.root.privateKey,
  );
  const s2Hop1 = await signCapabilityToken(
    {
      tokenId: 'cap-esc-orch-002',
      issuerDid: auth.orchestrator.identity.did,
      subjectDid: auth.specialist.identity.did,
      audienceDomain: 'crm-tool.partner-mesh.io',
      scopes: ['read:crm.accounts', 'write:billing.payout', 'admin:keys'],
      issuedAtMs: nowMs - 20_000,
      expiresAtMs: nowMs + 7_200_000,
      maxDepth: 2,
      hopIndex: 1,
      parentTokenId: s2Hop0.tokenId,
      nonce: 'n-esc-002',
    },
    auth.orchestrator.privateKey,
  );
  const s2Hop2 = await signCapabilityToken(
    {
      tokenId: 'cap-esc-spec-003',
      issuerDid: auth.specialist.identity.did,
      subjectDid: auth.verifier.identity.did,
      audienceDomain: 'edge-verifier.client.local',
      scopes: ['write:billing.payout'],
      issuedAtMs: nowMs - 5_000,
      expiresAtMs: nowMs + 3_600_000,
      maxDepth: 2,
      hopIndex: 2,
      parentTokenId: s2Hop1.tokenId,
      nonce: 'n-esc-003',
    },
    auth.specialist.privateKey,
  );

  // Scenario 3: Revoked Leaf Agent Certificate Blocked
  const revokedCrl = await signRevocationList(
    {
      crlId: 'crl-2026-12-03-emergency',
      issuerDid: auth.root.identity.did,
      updatedAt: new Date(nowMs).toISOString(),
      revokedTokenIds: ['cap-spec-edge-003'],
      revokedDids: [auth.specialist.identity.did],
      bloomBitSize: 256,
    },
    auth.root.privateKey,
  );

  // Scenario 4: Expired Token & Domain Mismatch Guard
  const s4Hop0 = await signCapabilityToken(
    {
      tokenId: 'cap-exp-root-001',
      issuerDid: auth.root.identity.did,
      subjectDid: auth.orchestrator.identity.did,
      audienceDomain: 'orchestrator.attestweb.dev',
      scopes: ['read:analytics', 'neurosan:crm.*'],
      issuedAtMs: nowMs - 7_200_000,
      expiresAtMs: nowMs + 7_200_000,
      maxDepth: 3,
      hopIndex: 0,
      parentTokenId: null,
      nonce: 'n-exp-001',
    },
    auth.root.privateKey,
  );
  const s4Hop1 = await signCapabilityToken(
    {
      tokenId: 'cap-exp-orch-002',
      issuerDid: auth.orchestrator.identity.did,
      subjectDid: auth.specialist.identity.did,
      audienceDomain: 'untrusted-mirror.example',
      scopes: ['read:analytics.summary'],
      issuedAtMs: nowMs - 3_600_000,
      expiresAtMs: nowMs - 600_000, // already expired 10 minutes ago
      maxDepth: 2,
      hopIndex: 1,
      parentTokenId: s4Hop0.tokenId,
      nonce: 'n-exp-002',
    },
    auth.orchestrator.privateKey,
  );

  const identities = [
    auth.root.identity,
    auth.orchestrator.identity,
    auth.specialist.identity,
    auth.verifier.identity,
  ];

  return [
    {
      id: 'valid-3hop',
      label: 'Valid 3-Hop Cross-Domain Agent Delegation',
      description:
        'Root Org Authority delegates read and Neuro-SAN CRM capabilities across three domains with strict scope attenuation and monotonic TTL narrowing.',
      expectedStatus: 'VERIFIED',
      identities,
      trustedRootDid: auth.root.identity.did,
      tokens: [s1Hop0, s1Hop1, s1Hop2],
      revocationList: cleanCrl,
      manifest,
      evaluatedAtMs: nowMs,
    },
    {
      id: 'privilege-escalation',
      label: 'Privilege Escalation Attack Rejected',
      description:
        'Orchestrator attempts to mint write:billing.payout and admin:keys on Hop 1 despite holding only read scopes. Cryptographic signature is valid, yet attenuation blocks escalation.',
      expectedStatus: 'REJECTED',
      identities,
      trustedRootDid: auth.root.identity.did,
      tokens: [s2Hop0, s2Hop1, s2Hop2],
      revocationList: cleanCrl,
      manifest,
      evaluatedAtMs: nowMs,
    },
    {
      id: 'revoked-leaf',
      label: 'Revoked Leaf Agent Certificate Blocked',
      description:
        'All ECDSA P-256 signatures and attenuated scopes are structurally valid, but the Specialist DID and leaf token ID appear in the Root-signed CRL Bloom filter.',
      expectedStatus: 'REJECTED',
      identities,
      trustedRootDid: auth.root.identity.did,
      tokens: [s1Hop0, s1Hop1, s1Hop2],
      revocationList: revokedCrl,
      manifest,
      evaluatedAtMs: nowMs,
    },
    {
      id: 'expired-domain',
      label: 'Expired Token & Domain Mismatch Guard',
      description:
        'Delegated token expired 10 minutes prior to evaluation and targets an unauthorized mirror domain outside .well-known/agent-manifest.json policy.',
      expectedStatus: 'REJECTED',
      identities,
      trustedRootDid: auth.root.identity.did,
      tokens: [s4Hop0, s4Hop1],
      revocationList: cleanCrl,
      manifest,
      evaluatedAtMs: nowMs,
    },
  ];
}

export async function runScenarioAudit(scenario: ScenarioDataset): Promise<TrustAuditResult> {
  return verifyDelegationChain({
    scenarioId: scenario.id,
    title: scenario.label,
    subtitle: scenario.description,
    identities: scenario.identities,
    trustedRootDid: scenario.trustedRootDid,
    tokens: scenario.tokens,
    revocationList: scenario.revocationList,
    manifest: scenario.manifest,
    evaluatedAtMs: scenario.evaluatedAtMs,
  });
}

export function tamperScenarioTokenScope(
  scenario: ScenarioDataset,
  hopIndex: number,
  injectedScope: string,
): ScenarioDataset {
  const nextTokens: CapabilityToken[] = scenario.tokens.map((tok, idx) => {
    if (idx !== hopIndex) return tok;
    return {
      ...tok,
      scopes: [...tok.scopes, injectedScope],
    };
  });
  return {
    ...scenario,
    id: `${scenario.id}-tampered`,
    label: `${scenario.label} (Tampered Hop ${hopIndex})`,
    description: `Simulated unsigned payload tamper: injected "${injectedScope}" into Hop ${hopIndex} after signature generation.`,
    tokens: nextTokens,
  };
}

export async function verifyCustomScenarioJson(rawJson: string): Promise<{
  ok: boolean;
  audit?: TrustAuditResult;
  error?: string;
}> {
  try {
    const parsed = JSON.parse(rawJson) as Partial<ScenarioDataset>;
    if (
      !parsed ||
      !Array.isArray(parsed.identities) ||
      !Array.isArray(parsed.tokens) ||
      !parsed.trustedRootDid ||
      !parsed.revocationList ||
      !parsed.manifest
    ) {
      return {
        ok: false,
        error:
          'JSON must include identities[], tokens[], trustedRootDid, revocationList, and manifest fields.',
      };
    }
    const audit = await verifyDelegationChain({
      scenarioId: parsed.id ?? 'custom-json',
      title: parsed.label ?? 'Custom Delegation Bundle Verification',
      subtitle: parsed.description ?? 'User-supplied manifest and capability chain audit',
      identities: parsed.identities,
      trustedRootDid: parsed.trustedRootDid,
      tokens: parsed.tokens,
      revocationList: parsed.revocationList,
      manifest: parsed.manifest,
      evaluatedAtMs: typeof parsed.evaluatedAtMs === 'number' ? parsed.evaluatedAtMs : Date.now(),
    });
    return { ok: true, audit };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Invalid JSON payload',
    };
  }
}

export function formatAuditMarkdownReport(audit: TrustAuditResult): string {
  const lines: string[] = [
    `# AttestWeb Studio — Cryptographic Trust Audit Report`,
    ``,
    `- **Scenario:** ${audit.title} (\`${audit.scenarioId}\`)`,
    `- **Verdict:** **${audit.overallStatus}**`,
    `- **Root Authority DID:** \`${audit.rootDid}\``,
    `- **Leaf Agent DID:** \`${audit.leafDid}\``,
    `- **CRL Status:** \`${audit.revocationStatus}\` (CRL Signature Verified: \`${audit.crlVerified}\`)`,
    `- **Chain Length:** ${audit.chainLength} hop(s)`,
    `- **Effective Leaf Scopes:** ${audit.effectiveScopes.length > 0 ? audit.effectiveScopes.map((s) => `\`${s}\``).join(', ') : '_None (chain rejected)_'}`,
    ``,
    `## Per-Hop Cryptographic Verification`,
    ``,
    `| Hop | Token ID | Audience Domain | Sig | Hash | Attenuated | TTL | CRL | Status |`,
    `| --- | --- | --- | --- | --- | --- | --- | --- | --- |`,
  ];

  for (const edge of audit.edges) {
    const c = edge.checks;
    lines.push(
      `| ${edge.hopIndex} | \`${edge.token.tokenId}\` | \`${edge.token.audienceDomain}\` | ${c.signatureValid ? 'PASS' : 'FAIL'} | ${c.payloadHashValid ? 'PASS' : 'FAIL'} | ${c.scopeAttenuated ? 'PASS' : 'FAIL'} | ${c.timeBounded && c.expiryWithinParent ? 'PASS' : 'FAIL'} | ${c.notRevoked ? 'PASS' : 'FAIL'} | **${edge.verified ? 'VERIFIED' : 'REJECTED'}** |`,
    );
  }

  if (audit.rejectionSummary.length > 0) {
    lines.push('', '## Rejection Findings', '');
    for (const reason of audit.rejectionSummary) {
      lines.push(`- ${reason}`);
    }
  }

  lines.push(
    '',
    '## Compiled Neuro-SAN `.hocon` Peer Trust Policy',
    '',
    '```hocon',
    audit.hoconTrustBlock,
    '```',
  );

  return lines.join('\n');
}
