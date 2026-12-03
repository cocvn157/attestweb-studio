import { describe, expect, it } from 'vitest';
import {
  areScopesAttenuated,
  base64UrlToBytes,
  buildRevocationBloomHex,
  bytesToBase64Url,
  canonicalizeJson,
  checkBloomMembership,
  compileHoconTrustPolicy,
  computeJwkFingerprint,
  constantTimeEqualHex,
  deriveDidKeyFromP256Jwk,
  encodeBase58Btc,
  generateAgentKeyPair,
  isScopeSubsumed,
  sha256Hex,
  signAgentManifest,
  signCapabilityToken,
  signRevocationList,
  verifyAgentManifestSignature,
  verifyCapabilitySignature,
  verifyDelegationChain,
  verifyRevocationListSignature,
} from '../shared/cryptoAttest';

describe('WebCrypto ECDSA P-256 & Key Identity Primitives', () => {
  it('generates ECDSA P-256 keypair with valid JWK and W3C did:key', async () => {
    const bundle = await generateAgentKeyPair({
      displayName: 'Test Authority',
      domain: 'test.attestweb.dev',
      role: 'root-authority',
    });
    expect(bundle.identity.did.startsWith('did:key:z')).toBe(true);
    expect(bundle.identity.publicKeyJwk.kty).toBe('EC');
    expect(bundle.identity.publicKeyJwk.crv).toBe('P-256');
    expect(bundle.identity.fingerprintSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('derives identical did:key deterministically from exported P-256 JWK', async () => {
    const bundle = await generateAgentKeyPair({
      displayName: 'Deterministic Node',
      domain: 'node.attestweb.dev',
      role: 'orchestrator',
    });
    const derived = deriveDidKeyFromP256Jwk(bundle.identity.publicKeyJwk);
    expect(derived).toBe(bundle.identity.did);
  });

  it('computes identical SHA-256 JWK fingerprint regardless of key property order', async () => {
    const bundle = await generateAgentKeyPair({
      displayName: 'FP Node',
      domain: 'fp.attestweb.dev',
      role: 'specialist',
    });
    const jwk = bundle.identity.publicKeyJwk;
    const reordered: JsonWebKey = { y: jwk.y, x: jwk.x, crv: jwk.crv, kty: jwk.kty };
    const fp1 = await computeJwkFingerprint(jwk);
    const fp2 = await computeJwkFingerprint(reordered);
    expect(fp1).toBe(fp2);
    expect(fp1).toBe(bundle.identity.fingerprintSha256);
  });

  it('throws when deriving did:key from incomplete JWK', () => {
    expect(() => deriveDidKeyFromP256Jwk({ kty: 'EC', crv: 'P-256' })).toThrow();
  });

  it('round-trips bytes through base64url encoding', () => {
    const raw = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const b64 = bytesToBase64Url(raw);
    expect(b64).not.toMatch(/[+/=]/);
    expect(base64UrlToBytes(b64)).toEqual(raw);
  });

  it('encodes leading zero bytes in base58btc as 1s', () => {
    const encoded = encodeBase58Btc(new Uint8Array([0, 0, 1]));
    expect(encoded).toBe('112');
  });

  it('compares hex fingerprints in constant time accurately', () => {
    const fp = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
    expect(constantTimeEqualHex(fp, fp.toUpperCase())).toBe(true);
    expect(constantTimeEqualHex(fp, fp.slice(0, -1) + '1')).toBe(false);
    expect(constantTimeEqualHex(fp, fp.slice(0, 10))).toBe(false);
    expect(constantTimeEqualHex('', '')).toBe(false);
  });

  it('canonicalizes nested JSON objects deterministically', () => {
    const a = canonicalizeJson({ b: 2, a: { z: true, m: [3, 1] }, u: undefined });
    const b = canonicalizeJson({ a: { m: [3, 1], z: true }, b: 2 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"m":[3,1],"z":true},"b":2}');
  });

  it('computes expected SHA-256 digest for known ASCII vector', async () => {
    const hash = await sha256Hex('abc');
    expect(hash).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('Capability Token Signing & Tamper Detection', () => {
  it('signs and verifies a capability token with real ECDSA P-256', async () => {
    const issuer = await generateAgentKeyPair({
      displayName: 'Issuer',
      domain: 'issuer.dev',
      role: 'root-authority',
    });
    const subject = await generateAgentKeyPair({
      displayName: 'Subject',
      domain: 'subject.dev',
      role: 'orchestrator',
    });
    const now = Date.now();
    const token = await signCapabilityToken(
      {
        tokenId: 'tok-1',
        issuerDid: issuer.identity.did,
        subjectDid: subject.identity.did,
        audienceDomain: 'subject.dev',
        scopes: ['read:crm.accounts'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
        maxDepth: 2,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 'nonce-1',
      },
      issuer.privateKey,
    );
    const res = await verifyCapabilitySignature(token, issuer.identity.publicKeyJwk);
    expect(res.payloadHashValid).toBe(true);
    expect(res.signatureValid).toBe(true);
  });

  it('detects scope tampering via both payloadHashValid and signatureValid', async () => {
    const issuer = await generateAgentKeyPair({
      displayName: 'Issuer',
      domain: 'issuer.dev',
      role: 'root-authority',
    });
    const now = Date.now();
    const token = await signCapabilityToken(
      {
        tokenId: 'tok-2',
        issuerDid: issuer.identity.did,
        subjectDid: 'did:key:zFakeSubject',
        audienceDomain: 'subject.dev',
        scopes: ['read:docs'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
        maxDepth: 1,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 'nonce-2',
      },
      issuer.privateKey,
    );
    const tampered = { ...token, scopes: ['read:docs', 'admin:root'] };
    const res = await verifyCapabilitySignature(tampered, issuer.identity.publicKeyJwk);
    expect(res.payloadHashValid).toBe(false);
    expect(res.signatureValid).toBe(false);
  });

  it('fails signature verification when verified against wrong public key', async () => {
    const issuer = await generateAgentKeyPair({
      displayName: 'Issuer',
      domain: 'issuer.dev',
      role: 'root-authority',
    });
    const attacker = await generateAgentKeyPair({
      displayName: 'Attacker',
      domain: 'evil.dev',
      role: 'specialist',
    });
    const now = Date.now();
    const token = await signCapabilityToken(
      {
        tokenId: 'tok-3',
        issuerDid: issuer.identity.did,
        subjectDid: attacker.identity.did,
        audienceDomain: 'evil.dev',
        scopes: ['read:public'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
        maxDepth: 1,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 'nonce-3',
      },
      issuer.privateKey,
    );
    const res = await verifyCapabilitySignature(token, attacker.identity.publicKeyJwk);
    expect(res.payloadHashValid).toBe(true);
    expect(res.signatureValid).toBe(false);
  });

  it('handles empty or corrupted base64url signatures gracefully without throwing', async () => {
    const issuer = await generateAgentKeyPair({
      displayName: 'Issuer',
      domain: 'issuer.dev',
      role: 'root-authority',
    });
    const now = Date.now();
    const token = await signCapabilityToken(
      {
        tokenId: 'tok-4',
        issuerDid: issuer.identity.did,
        subjectDid: issuer.identity.did,
        audienceDomain: 'issuer.dev',
        scopes: ['read:self'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
        maxDepth: 0,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 'nonce-4',
      },
      issuer.privateKey,
    );
    const blankSig = { ...token, signatureB64Url: '' };
    expect((await verifyCapabilitySignature(blankSig, issuer.identity.publicKeyJwk)).signatureValid).toBe(
      false,
    );
    const corruptSig = { ...token, signatureB64Url: '%%%invalid%%%' };
    expect((await verifyCapabilitySignature(corruptSig, issuer.identity.publicKeyJwk)).signatureValid).toBe(
      false,
    );
  });
});

describe('Scope Attenuation Rules', () => {
  it('allows exact scope match', () => {
    expect(isScopeSubsumed('read:analytics', ['read:analytics'])).toBe(true);
  });

  it('allows hierarchical dot narrowing from parent scope', () => {
    expect(isScopeSubsumed('read:analytics.summary', ['read:analytics'])).toBe(true);
    expect(isScopeSubsumed('read:analytics.q4.eu', ['read:analytics'])).toBe(true);
  });

  it('allows hierarchical colon narrowing from parent scope', () => {
    expect(isScopeSubsumed('neurosan:crm:lookup', ['neurosan:crm'])).toBe(true);
  });

  it('allows wildcard suffix narrowing with .* and :*', () => {
    expect(isScopeSubsumed('neurosan:crm.lookup', ['neurosan:crm.*'])).toBe(true);
    expect(isScopeSubsumed('read:ledger', ['read:*'])).toBe(true);
  });

  it('blocks privilege escalation across verbs or unrelated namespaces', () => {
    const res = areScopesAttenuated(
      ['read:analytics.summary', 'write:billing.payout', 'admin:keys'],
      ['read:analytics', 'neurosan:crm.*'],
    );
    expect(res.ok).toBe(false);
    expect(res.escalatedScopes).toEqual(['write:billing.payout', 'admin:keys']);
  });

  it('blocks child from minting wildcards not held by parent', () => {
    const res = areScopesAttenuated(['read:analytics.*'], ['read:analytics.summary']);
    expect(res.ok).toBe(false);
    expect(res.escalatedScopes).toEqual(['read:analytics.*']);
  });

  it('rejects empty child scope arrays', () => {
    const res = areScopesAttenuated([], ['read:analytics']);
    expect(res.ok).toBe(false);
    expect(res.escalatedScopes).toContain('<empty-scope-set>');
  });
});

describe('CRL Bloom Filter, Manifest Signatures & HOCON Compiler', () => {
  it('sets and checks Bloom filter membership accurately', () => {
    const bloom = buildRevocationBloomHex(['tok-revoked-1', 'did:key:zRevokedAgent'], 256);
    expect(checkBloomMembership('tok-revoked-1', bloom, 256)).toBe(true);
    expect(checkBloomMembership('did:key:zRevokedAgent', bloom, 256)).toBe(true);
    expect(checkBloomMembership('tok-clean-99999', bloom, 256)).toBe(false);
  });

  it('signs and verifies a RevocationList and detects CRL tampering', async () => {
    const root = await generateAgentKeyPair({
      displayName: 'Root',
      domain: 'root.dev',
      role: 'root-authority',
    });
    const crl = await signRevocationList(
      {
        crlId: 'crl-test-1',
        issuerDid: root.identity.did,
        updatedAt: '2026-12-03T00:00:00Z',
        revokedTokenIds: ['cap-bad-1'],
        revokedDids: [],
        bloomBitSize: 256,
      },
      root.privateKey,
    );
    expect(await verifyRevocationListSignature(crl, root.identity.publicKeyJwk)).toBe(true);
    const tamperedCrl = { ...crl, revokedTokenIds: [] };
    expect(await verifyRevocationListSignature(tamperedCrl, root.identity.publicKeyJwk)).toBe(false);
  });

  it('signs and verifies an AgentManifestDocument', async () => {
    const root = await generateAgentKeyPair({
      displayName: 'Root',
      domain: 'root.dev',
      role: 'root-authority',
    });
    const manifest = await signAgentManifest(
      {
        schemaVersion: '1.0.0',
        agentDid: root.identity.did,
        name: 'Mesh Manifest',
        domain: 'root.dev',
        trustAnchorDid: root.identity.did,
        publicKeyJwk: root.identity.publicKeyJwk,
        fingerprintSha256: root.identity.fingerprintSha256,
        supportedCapabilities: ['read:crm'],
        neurosanNetworkRef: 'test.network.hocon',
        delegationPolicy: {
          maxDepth: 2,
          requireAttenuation: true,
          requireCrlCheck: true,
          signatureAlgorithm: 'ECDSA-P256-SHA256',
          allowedDomains: ['root.dev'],
        },
        crlEndpoint: 'https://root.dev/crl.json',
      },
      root.privateKey,
    );
    expect(await verifyAgentManifestSignature(manifest, root.identity.publicKeyJwk)).toBe(true);
    const modified = { ...manifest, name: 'Hijacked Manifest' };
    expect(await verifyAgentManifestSignature(modified, root.identity.publicKeyJwk)).toBe(false);
  });

  it('compiles Neuro-SAN .hocon peer trust matrix cleanly', async () => {
    const root = await generateAgentKeyPair({
      displayName: 'Root',
      domain: 'root.dev',
      role: 'root-authority',
    });
    const hocon = compileHoconTrustPolicy({
      networkName: 'attestweb_trust.network.hocon',
      rootIdentity: root.identity,
      policies: [
        {
          agentName: 'crm_specialist',
          did: 'did:key:zSpecialist',
          domain: 'crm.partner.io',
          allowedScopes: ['read:crm.accounts'],
          maxDelegationDepth: 2,
          requireVerifiedSignature: true,
          trustAnchorFingerprint: root.identity.fingerprintSha256,
          allowSubagents: false,
        },
      ],
      crlEndpoint: 'https://cocvn157.github.io/attestweb-studio/agent-manifest.json#crl',
    });
    expect(hocon).toContain('network_name: "attestweb_trust.network.hocon"');
    expect(hocon).toContain('trust_protocol: "attestweb-ecdsa-p256-v1"');
    expect(hocon).toContain('"crm_specialist": {');
    expect(hocon).toContain('require_ecdsa_p256: true');
    expect(hocon).toContain('attenuated_scopes: ["read:crm.accounts"]');
  });

  it('rejects chain when child maxDepth exceeds parent maxDepth', async () => {
    const root = await generateAgentKeyPair({
      displayName: 'Root',
      domain: 'root.dev',
      role: 'root-authority',
    });
    const orch = await generateAgentKeyPair({
      displayName: 'Orch',
      domain: 'orch.dev',
      role: 'orchestrator',
    });
    const spec = await generateAgentKeyPair({
      displayName: 'Spec',
      domain: 'spec.dev',
      role: 'specialist',
    });
    const now = Date.now();
    const crl = await signRevocationList(
      {
        crlId: 'crl-depth',
        issuerDid: root.identity.did,
        updatedAt: new Date(now).toISOString(),
        revokedTokenIds: [],
        revokedDids: [],
        bloomBitSize: 256,
      },
      root.privateKey,
    );
    const manifest = await signAgentManifest(
      {
        schemaVersion: '1.0.0',
        agentDid: orch.identity.did,
        name: 'Depth Test',
        domain: 'orch.dev',
        trustAnchorDid: root.identity.did,
        publicKeyJwk: orch.identity.publicKeyJwk,
        fingerprintSha256: orch.identity.fingerprintSha256,
        supportedCapabilities: ['read:crm'],
        neurosanNetworkRef: 'depth.hocon',
        delegationPolicy: {
          maxDepth: 2,
          requireAttenuation: true,
          requireCrlCheck: true,
          signatureAlgorithm: 'ECDSA-P256-SHA256',
          allowedDomains: ['root.dev', 'orch.dev', 'spec.dev'],
        },
        crlEndpoint: 'https://root.dev/crl',
      },
      root.privateKey,
    );
    const hop0 = await signCapabilityToken(
      {
        tokenId: 'd-0',
        issuerDid: root.identity.did,
        subjectDid: orch.identity.did,
        audienceDomain: 'orch.dev',
        scopes: ['read:crm'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 60_000,
        maxDepth: 1,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 'd0',
      },
      root.privateKey,
    );
    const hop1 = await signCapabilityToken(
      {
        tokenId: 'd-1',
        issuerDid: orch.identity.did,
        subjectDid: spec.identity.did,
        audienceDomain: 'spec.dev',
        scopes: ['read:crm'],
        issuedAtMs: now - 500,
        expiresAtMs: now + 50_000,
        maxDepth: 3, // illegal widening!
        hopIndex: 1,
        parentTokenId: 'd-0',
        nonce: 'd1',
      },
      orch.privateKey,
    );

    const result = await verifyDelegationChain({
      scenarioId: 'depth-widening',
      title: 'Depth Widening',
      subtitle: 'Test',
      identities: [root.identity, orch.identity, spec.identity],
      trustedRootDid: root.identity.did,
      tokens: [hop0, hop1],
      revocationList: crl,
      manifest,
      evaluatedAtMs: now,
    });
    expect(result.overallStatus).toBe('REJECTED');
    expect(result.edges[1].checks.depthWithinLimit).toBe(false);
  });

  it('rejects chain when child expiry exceeds parent expiry', async () => {
    const root = await generateAgentKeyPair({
      displayName: 'Root',
      domain: 'root.dev',
      role: 'root-authority',
    });
    const orch = await generateAgentKeyPair({
      displayName: 'Orch',
      domain: 'orch.dev',
      role: 'orchestrator',
    });
    const spec = await generateAgentKeyPair({
      displayName: 'Spec',
      domain: 'spec.dev',
      role: 'specialist',
    });
    const now = Date.now();
    const crl = await signRevocationList(
      {
        crlId: 'crl-ttl',
        issuerDid: root.identity.did,
        updatedAt: new Date(now).toISOString(),
        revokedTokenIds: [],
        revokedDids: [],
        bloomBitSize: 256,
      },
      root.privateKey,
    );
    const manifest = await signAgentManifest(
      {
        schemaVersion: '1.0.0',
        agentDid: orch.identity.did,
        name: 'TTL Test',
        domain: 'orch.dev',
        trustAnchorDid: root.identity.did,
        publicKeyJwk: orch.identity.publicKeyJwk,
        fingerprintSha256: orch.identity.fingerprintSha256,
        supportedCapabilities: ['read:crm'],
        neurosanNetworkRef: 'ttl.hocon',
        delegationPolicy: {
          maxDepth: 2,
          requireAttenuation: true,
          requireCrlCheck: true,
          signatureAlgorithm: 'ECDSA-P256-SHA256',
          allowedDomains: ['root.dev', 'orch.dev', 'spec.dev'],
        },
        crlEndpoint: 'https://root.dev/crl',
      },
      root.privateKey,
    );
    const hop0 = await signCapabilityToken(
      {
        tokenId: 't-0',
        issuerDid: root.identity.did,
        subjectDid: orch.identity.did,
        audienceDomain: 'orch.dev',
        scopes: ['read:crm'],
        issuedAtMs: now - 1000,
        expiresAtMs: now + 30_000,
        maxDepth: 2,
        hopIndex: 0,
        parentTokenId: null,
        nonce: 't0',
      },
      root.privateKey,
    );
    const hop1 = await signCapabilityToken(
      {
        tokenId: 't-1',
        issuerDid: orch.identity.did,
        subjectDid: spec.identity.did,
        audienceDomain: 'spec.dev',
        scopes: ['read:crm'],
        issuedAtMs: now - 500,
        expiresAtMs: now + 90_000, // exceeds parent expiry!
        maxDepth: 2,
        hopIndex: 1,
        parentTokenId: 't-0',
        nonce: 't1',
      },
      orch.privateKey,
    );
    const result = await verifyDelegationChain({
      scenarioId: 'ttl-overflow',
      title: 'TTL Overflow',
      subtitle: 'Test',
      identities: [root.identity, orch.identity, spec.identity],
      trustedRootDid: root.identity.did,
      tokens: [hop0, hop1],
      revocationList: crl,
      manifest,
      evaluatedAtMs: now,
    });
    expect(result.overallStatus).toBe('REJECTED');
    expect(result.edges[1].checks.expiryWithinParent).toBe(false);
  });
});
