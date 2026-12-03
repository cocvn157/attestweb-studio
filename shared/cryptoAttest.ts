import type {
  AgentIdentity,
  AgentKeyBundle,
  AgentManifestDocument,
  AgentRole,
  CapabilityToken,
  CapabilityTokenPayload,
  DelegationEdge,
  HoconPeerPolicy,
  HopVerificationChecks,
  RevocationList,
  TrustAuditResult,
} from './types';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error('WebCrypto subtle API is unavailable in this runtime.');
  }
  return globalThis.crypto.subtle;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function encodeBase58Btc(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  const digits = [0];
  for (let i = 0; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let result = '';
  for (let i = 0; i < bytes.length && bytes[i] === 0; i += 1) {
    result += '1';
  }
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    result += BASE58_ALPHABET[digits[i]];
  }
  return result;
}

/**
 * Constant-time comparison for hex fingerprints or fixed-format tokens.
 * Never returns early on mismatch before checking all characters.
 */
export function constantTimeEqualHex(a: string, b: string): boolean {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  const maxLen = Math.max(normA.length, normB.length);
  let diff = normA.length ^ normB.length;
  for (let i = 0; i < maxLen; i += 1) {
    const ca = i < normA.length ? normA.charCodeAt(i) : 0;
    const cb = i < normB.length ? normB.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0 && maxLen > 0;
}

/**
 * Deterministic canonical JSON serializer with recursively sorted keys.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const entries = keys
    .filter((k) => record[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`);
  return `{${entries.join(',')}}`;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const subtle = getSubtle();
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const buf = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  const digest = await subtle.digest('SHA-256', buf);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeJwkFingerprint(publicKeyJwk: JsonWebKey): Promise<string> {
  const canonicalJwk = canonicalizeJson({
    crv: publicKeyJwk.crv ?? 'P-256',
    kty: publicKeyJwk.kty ?? 'EC',
    x: publicKeyJwk.x ?? '',
    y: publicKeyJwk.y ?? '',
  });
  return sha256Hex(canonicalJwk);
}

/**
 * Derives a deterministic W3C did:key identifier from a P-256 public JWK.
 * Uses multicodec varint [0x80, 0x24] (p256-pub 0x1200) + compressed 33-byte point.
 */
export function deriveDidKeyFromP256Jwk(publicKeyJwk: JsonWebKey): string {
  if (!publicKeyJwk.x || !publicKeyJwk.y) {
    throw new Error('Public JWK missing x/y coordinates');
  }
  const xBytes = base64UrlToBytes(publicKeyJwk.x);
  const yBytes = base64UrlToBytes(publicKeyJwk.y);
  if (xBytes.length !== 32 || yBytes.length !== 32) {
    throw new Error('Expected 32-byte P-256 coordinates');
  }
  const prefixByte = (yBytes[31] & 1) === 0 ? 0x02 : 0x03;
  const multicodec = new Uint8Array(2 + 1 + 32);
  multicodec[0] = 0x80;
  multicodec[1] = 0x24;
  multicodec[2] = prefixByte;
  multicodec.set(xBytes, 3);
  return `did:key:z${encodeBase58Btc(multicodec)}`;
}

export async function generateAgentKeyPair(params: {
  displayName: string;
  domain: string;
  role: AgentRole;
  createdAt?: string;
}): Promise<AgentKeyBundle> {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const publicKeyJwk = await subtle.exportKey('jwk', keyPair.publicKey);
  const cleanPublicJwk: JsonWebKey = {
    kty: publicKeyJwk.kty,
    crv: publicKeyJwk.crv,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
    ext: true,
    key_ops: ['verify'],
  };
  const fingerprintSha256 = await computeJwkFingerprint(cleanPublicJwk);
  const did = deriveDidKeyFromP256Jwk(cleanPublicJwk);
  return {
    identity: {
      did,
      displayName: params.displayName,
      domain: params.domain,
      role: params.role,
      publicKeyJwk: cleanPublicJwk,
      fingerprintSha256,
      createdAt: params.createdAt ?? new Date().toISOString(),
    },
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
  };
}

export async function importPublicKeyFromJwk(publicKeyJwk: JsonWebKey): Promise<CryptoKey> {
  const subtle = getSubtle();
  return subtle.importKey(
    'jwk',
    {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
      ext: true,
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify'],
  );
}

export function extractTokenPayload(token: CapabilityTokenPayload): CapabilityTokenPayload {
  return {
    tokenId: token.tokenId,
    issuerDid: token.issuerDid,
    subjectDid: token.subjectDid,
    audienceDomain: token.audienceDomain,
    scopes: [...token.scopes],
    issuedAtMs: token.issuedAtMs,
    expiresAtMs: token.expiresAtMs,
    maxDepth: token.maxDepth,
    hopIndex: token.hopIndex,
    parentTokenId: token.parentTokenId,
    nonce: token.nonce,
  };
}

export async function signCapabilityToken(
  payload: CapabilityTokenPayload,
  issuerPrivateKey: CryptoKey,
): Promise<CapabilityToken> {
  const subtle = getSubtle();
  const normalizedPayload = extractTokenPayload(payload);
  const canonical = canonicalizeJson(normalizedPayload);
  const payloadHashHex = await sha256Hex(canonical);
  const signatureBuffer = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    issuerPrivateKey,
    encoder.encode(canonical),
  );
  return {
    ...normalizedPayload,
    payloadHashHex,
    signatureB64Url: bytesToBase64Url(new Uint8Array(signatureBuffer)),
  };
}

export async function verifyCapabilitySignature(
  token: CapabilityToken,
  issuerPublicJwk: JsonWebKey,
): Promise<{ payloadHashValid: boolean; signatureValid: boolean }> {
  const canonical = canonicalizeJson(extractTokenPayload(token));
  const computedHash = await sha256Hex(canonical);
  const payloadHashValid = constantTimeEqualHex(computedHash, token.payloadHashHex);
  if (!token.signatureB64Url) {
    return { payloadHashValid, signatureValid: false };
  }
  try {
    const subtle = getSubtle();
    const key = await importPublicKeyFromJwk(issuerPublicJwk);
    const sigBytes = base64UrlToBytes(token.signatureB64Url);
    const sigBuf = sigBytes.buffer.slice(sigBytes.byteOffset, sigBytes.byteOffset + sigBytes.byteLength) as ArrayBuffer;
    const signatureValid = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigBuf,
      encoder.encode(canonical),
    );
    return { payloadHashValid, signatureValid };
  } catch {
    return { payloadHashValid, signatureValid: false };
  }
}

/**
 * Checks if a single child scope is strictly subsumed by any scope in parentScopes.
 * Rules:
 * - Exact match: "read:analytics" <= "read:analytics"
 * - Hierarchical sub-namespace: "read:analytics.summary" <= "read:analytics"
 * - Wildcard suffix in parent: "neurosan:crm.*" subsumes "neurosan:crm.lookup" (and "neurosan:crm.read")
 * - Action verbs NEVER escalate ("write:*" cannot come from "read:*", "admin:*" cannot come from "read:*")
 */
export function isScopeSubsumed(childScope: string, parentScopes: string[]): boolean {
  const child = childScope.trim();
  if (!child || child.includes('*')) {
    // Prevent child from minting wildcards unless parent explicitly holds the exact wildcard
    return parentScopes.some((p) => p.trim() === child);
  }
  return parentScopes.some((rawParent) => {
    const parent = rawParent.trim();
    if (!parent) return false;
    if (parent === child) return true;
    if (parent.endsWith('.*')) {
      const prefix = parent.slice(0, -1); // keep trailing dot
      return child.startsWith(prefix);
    }
    if (parent.endsWith(':*')) {
      const prefix = parent.slice(0, -1); // keep trailing colon
      return child.startsWith(prefix);
    }
    // Hierarchical dot or colon narrowing: e.g. parent="read:analytics", child="read:analytics.summary"
    if (child.startsWith(`${parent}.`) || child.startsWith(`${parent}:`)) {
      return true;
    }
    return false;
  });
}

export function areScopesAttenuated(childScopes: string[], parentScopes: string[]): {
  ok: boolean;
  escalatedScopes: string[];
} {
  if (childScopes.length === 0) {
    return { ok: false, escalatedScopes: ['<empty-scope-set>'] };
  }
  const escalatedScopes = childScopes.filter((scope) => !isScopeSubsumed(scope, parentScopes));
  return {
    ok: escalatedScopes.length === 0,
    escalatedScopes,
  };
}

function fnv1aHash(str: string, seed: number): number {
  let hash = seed >>> 0;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

export function buildRevocationBloomHex(entries: string[], bitSize = 256): string {
  const byteLen = Math.ceil(bitSize / 8);
  const bytes = new Uint8Array(byteLen);
  const seeds = [0x811c9dc5, 0x9e3779b9, 0x243f6a88];
  for (const item of entries) {
    for (const seed of seeds) {
      const bitIndex = fnv1aHash(item, seed) % bitSize;
      bytes[bitIndex >> 3] |= 1 << (bitIndex & 7);
    }
  }
  return bytesToHex(bytes);
}

export function checkBloomMembership(entry: string, bloomHex: string, bitSize = 256): boolean {
  if (!bloomHex) return false;
  try {
    const bytes = hexToBytes(bloomHex);
    const seeds = [0x811c9dc5, 0x9e3779b9, 0x243f6a88];
    return seeds.every((seed) => {
      const bitIndex = fnv1aHash(entry, seed) % bitSize;
      const byteIdx = bitIndex >> 3;
      return byteIdx < bytes.length && (bytes[byteIdx] & (1 << (bitIndex & 7))) !== 0;
    });
  } catch {
    return false;
  }
}

export async function signRevocationList(
  crl: Omit<RevocationList, 'bloomHex' | 'crlSignatureB64Url'>,
  issuerPrivateKey: CryptoKey,
): Promise<RevocationList> {
  const subtle = getSubtle();
  const entries = [...crl.revokedTokenIds, ...crl.revokedDids];
  const bloomHex = buildRevocationBloomHex(entries, crl.bloomBitSize);
  const payloadToSign = canonicalizeJson({
    crlId: crl.crlId,
    issuerDid: crl.issuerDid,
    updatedAt: crl.updatedAt,
    revokedTokenIds: [...crl.revokedTokenIds].sort(),
    revokedDids: [...crl.revokedDids].sort(),
    bloomBitSize: crl.bloomBitSize,
    bloomHex,
  });
  const sig = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    issuerPrivateKey,
    encoder.encode(payloadToSign),
  );
  return {
    ...crl,
    bloomHex,
    crlSignatureB64Url: bytesToBase64Url(new Uint8Array(sig)),
  };
}

export async function verifyRevocationListSignature(
  crl: RevocationList,
  issuerPublicJwk: JsonWebKey,
): Promise<boolean> {
  if (!crl.crlSignatureB64Url) return false;
  try {
    const subtle = getSubtle();
    const key = await importPublicKeyFromJwk(issuerPublicJwk);
    const payloadToSign = canonicalizeJson({
      crlId: crl.crlId,
      issuerDid: crl.issuerDid,
      updatedAt: crl.updatedAt,
      revokedTokenIds: [...crl.revokedTokenIds].sort(),
      revokedDids: [...crl.revokedDids].sort(),
      bloomBitSize: crl.bloomBitSize,
      bloomHex: crl.bloomHex,
    });
    const sigBytes = base64UrlToBytes(crl.crlSignatureB64Url);
    const sigBuf = sigBytes.buffer.slice(sigBytes.byteOffset, sigBytes.byteOffset + sigBytes.byteLength) as ArrayBuffer;
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigBuf,
      encoder.encode(payloadToSign),
    );
  } catch {
    return false;
  }
}

export async function signAgentManifest(
  manifestWithoutSig: Omit<AgentManifestDocument, 'manifestSignatureB64Url'>,
  signerPrivateKey: CryptoKey,
): Promise<AgentManifestDocument> {
  const subtle = getSubtle();
  const canonical = canonicalizeJson(manifestWithoutSig);
  const sig = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signerPrivateKey,
    encoder.encode(canonical),
  );
  return {
    ...manifestWithoutSig,
    manifestSignatureB64Url: bytesToBase64Url(new Uint8Array(sig)),
  };
}

export async function verifyAgentManifestSignature(
  manifest: AgentManifestDocument,
  signerPublicJwk: JsonWebKey,
): Promise<boolean> {
  if (!manifest.manifestSignatureB64Url) return false;
  try {
    const subtle = getSubtle();
    const key = await importPublicKeyFromJwk(signerPublicJwk);
    const { manifestSignatureB64Url: _sig, ...rest } = manifest;
    const canonical = canonicalizeJson(rest);
    const sigBytes = base64UrlToBytes(manifest.manifestSignatureB64Url);
    const sigBuf = sigBytes.buffer.slice(sigBytes.byteOffset, sigBytes.byteOffset + sigBytes.byteLength) as ArrayBuffer;
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigBuf,
      encoder.encode(canonical),
    );
  } catch {
    return false;
  }
}

export function compileHoconTrustPolicy(params: {
  networkName: string;
  rootIdentity: AgentIdentity;
  policies: HoconPeerPolicy[];
  crlEndpoint: string;
}): string {
  const { networkName, rootIdentity, policies, crlEndpoint } = params;
  const peerBlocks = policies
    .map((p) => {
      const scopesFormatted = p.allowedScopes.map((s) => `"${s}"`).join(', ');
      return `    "${p.agentName}": {
      did: "${p.did}"
      domain: "${p.domain}"
      trust_anchor_sha256: "${p.trustAnchorFingerprint}"
      require_ecdsa_p256: ${p.requireVerifiedSignature}
      max_delegation_depth: ${p.maxDelegationDepth}
      allow_subagents: ${p.allowSubagents}
      attenuated_scopes: [${scopesFormatted}]
    }`;
    })
    .join('\n');

  return `# Generated by AttestWeb Studio — Zero-Server Agentic Trust Compiler
# Neuro-SAN Cryptographic Peer Trust & Delegation Matrix
{
  network_name: "${networkName}"
  trust_protocol: "attestweb-ecdsa-p256-v1"
  root_authority: {
    did: "${rootIdentity.did}"
    domain: "${rootIdentity.domain}"
    fingerprint_sha256: "${rootIdentity.fingerprintSha256}"
  }
  revocation_policy: {
    crl_endpoint: "${crlEndpoint}"
    bloom_filter_precheck: true
    fail_closed_on_revoked: true
  }
  peer_trust_matrix: {
${peerBlocks}
  }
}`;
}

export interface VerifyChainInput {
  scenarioId: string;
  title: string;
  subtitle: string;
  identities: AgentIdentity[];
  trustedRootDid: string;
  tokens: CapabilityToken[];
  revocationList: RevocationList;
  manifest: AgentManifestDocument;
  evaluatedAtMs: number;
}

export async function verifyDelegationChain(input: VerifyChainInput): Promise<TrustAuditResult> {
  const identityByDid = new Map<string, AgentIdentity>();
  for (const id of input.identities) {
    identityByDid.set(id.did, id);
  }

  const rootIdentity = identityByDid.get(input.trustedRootDid);
  const crlVerified = rootIdentity
    ? await verifyRevocationListSignature(input.revocationList, rootIdentity.publicKeyJwk)
    : false;

  const edges: DelegationEdge[] = [];
  const rejectionSummary: string[] = [];
  let anyRevoked = false;
  let prefixChainVerified = true;

  for (let i = 0; i < input.tokens.length; i += 1) {
    const token = input.tokens[i];
    const issuerIdentity = identityByDid.get(token.issuerDid);
    const subjectIdentity = identityByDid.get(token.subjectDid);
    const parentToken = i > 0 ? input.tokens[i - 1] : null;
    const failureReasons: string[] = [];

    // 1. Issuer DID <-> JWK binding check
    let issuerKeyMatchesDid = false;
    if (issuerIdentity) {
      try {
        const derivedDid = deriveDidKeyFromP256Jwk(issuerIdentity.publicKeyJwk);
        const recomputedFp = await computeJwkFingerprint(issuerIdentity.publicKeyJwk);
        issuerKeyMatchesDid =
          derivedDid === issuerIdentity.did &&
          constantTimeEqualHex(recomputedFp, issuerIdentity.fingerprintSha256);
      } catch {
        issuerKeyMatchesDid = false;
      }
    }
    if (!issuerKeyMatchesDid) {
      failureReasons.push(`Issuer ${token.issuerDid.slice(0, 24)}... lacks verified DID:key binding`);
    }

    // 2. Payload hash + ECDSA P-256 signature verification
    const sigRes = issuerIdentity
      ? await verifyCapabilitySignature(token, issuerIdentity.publicKeyJwk)
      : { payloadHashValid: false, signatureValid: false };

    if (!sigRes.payloadHashValid) {
      failureReasons.push(`Hop ${i}: SHA-256 canonical payload hash mismatch (tampered claim)`);
    }
    if (!sigRes.signatureValid) {
      failureReasons.push(`Hop ${i}: ECDSA P-256 signature verification failed`);
    }

    // 3. Chain linkage check (including upstream hop verification)
    const directLinkOk =
      i === 0
        ? token.issuerDid === input.trustedRootDid && token.parentTokenId === null
        : parentToken !== null &&
          token.issuerDid === parentToken.subjectDid &&
          token.parentTokenId === parentToken.tokenId;
    const chainLinkValid = directLinkOk && (i === 0 || prefixChainVerified);

    if (!directLinkOk) {
      if (i === 0) {
        failureReasons.push('Root hop issuer does not match trusted root authority DID');
      } else {
        failureReasons.push(`Hop ${i}: Issuer DID or parentTokenId does not chain from hop ${i - 1}`);
      }
    } else if (i > 0 && !prefixChainVerified) {
      failureReasons.push(`Hop ${i}: Upstream hop ${i - 1} failed verification; downstream trust invalidated`);
    }

    // 4. Depth check
    const depthWithinLimit =
      token.hopIndex === i &&
      token.hopIndex <= token.maxDepth &&
      (parentToken === null || token.maxDepth <= parentToken.maxDepth);

    if (!depthWithinLimit) {
      failureReasons.push(
        `Hop ${i}: Delegation depth ${token.hopIndex} exceeds maxDepth ${token.maxDepth} or parent depth`,
      );
    }

    // 5. Scope attenuation check
    let scopeAttenuated = token.scopes.length > 0;
    if (parentToken) {
      const att = areScopesAttenuated(token.scopes, parentToken.scopes);
      scopeAttenuated = att.ok;
      if (!att.ok) {
        failureReasons.push(
          `Hop ${i}: Privilege escalation blocked for scope(s): ${att.escalatedScopes.join(', ')}`,
        );
      }
    } else if (!scopeAttenuated) {
      failureReasons.push(`Hop ${i}: Capability token declares zero scopes`);
    }

    // 6. Time bounded + parent expiry bound
    const timeBounded =
      token.issuedAtMs <= input.evaluatedAtMs &&
      token.expiresAtMs > input.evaluatedAtMs &&
      token.expiresAtMs > token.issuedAtMs;

    if (!timeBounded) {
      if (token.expiresAtMs <= input.evaluatedAtMs) {
        failureReasons.push(`Hop ${i}: Token expired before evaluation timestamp`);
      } else {
        failureReasons.push(`Hop ${i}: Token issuedAtMs/expiresAtMs window invalid`);
      }
    }

    const expiryWithinParent =
      parentToken === null
        ? true
        : token.expiresAtMs <= parentToken.expiresAtMs && token.issuedAtMs >= parentToken.issuedAtMs;

    if (!expiryWithinParent) {
      failureReasons.push(`Hop ${i}: Child token expiry exceeds parent token validity window`);
    }

    // 7. Domain authorization check
    const allowedDomains = input.manifest.delegationPolicy.allowedDomains;
    const subjectDomainMatch = subjectIdentity ? subjectIdentity.domain === token.audienceDomain : false;
    const domainInPolicy =
      allowedDomains.length === 0 || allowedDomains.includes(token.audienceDomain);
    const domainAuthorized = subjectDomainMatch && domainInPolicy;
    if (!domainAuthorized) {
      failureReasons.push(
        `Hop ${i}: Audience domain "${token.audienceDomain}" unauthorized or mismatches subject domain`,
      );
    }

    // 8. Revocation CRL + Bloom check
    const tokenRevokedInSet = input.revocationList.revokedTokenIds.includes(token.tokenId);
    const issuerRevokedInSet = input.revocationList.revokedDids.includes(token.issuerDid);
    const subjectRevokedInSet = input.revocationList.revokedDids.includes(token.subjectDid);
    const bloomHitToken = checkBloomMembership(
      token.tokenId,
      input.revocationList.bloomHex,
      input.revocationList.bloomBitSize,
    );
    const bloomHitSubject = checkBloomMembership(
      token.subjectDid,
      input.revocationList.bloomHex,
      input.revocationList.bloomBitSize,
    );
    const isRevoked =
      tokenRevokedInSet ||
      issuerRevokedInSet ||
      subjectRevokedInSet ||
      (bloomHitToken && tokenRevokedInSet) ||
      (bloomHitSubject && subjectRevokedInSet);
    const notRevoked = !isRevoked;

    if (!notRevoked) {
      anyRevoked = true;
      failureReasons.push(
        `Hop ${i}: Certificate or token revoked in CRL (${input.revocationList.crlId})`,
      );
    }

    const checks: HopVerificationChecks = {
      payloadHashValid: sigRes.payloadHashValid,
      signatureValid: sigRes.signatureValid,
      issuerKeyMatchesDid,
      chainLinkValid,
      scopeAttenuated,
      timeBounded,
      expiryWithinParent,
      depthWithinLimit,
      domainAuthorized,
      notRevoked,
    };

    const verified = Object.values(checks).every(Boolean);
    prefixChainVerified = prefixChainVerified && verified;
    rejectionSummary.push(...failureReasons);

    edges.push({
      edgeId: `edge-hop-${i}`,
      fromDid: token.issuerDid,
      toDid: token.subjectDid,
      hopIndex: i,
      token,
      verified,
      checks,
      failureReasons,
    });
  }

  const allVerified = edges.length > 0 && edges.every((e) => e.verified);
  const lastToken = input.tokens[input.tokens.length - 1];
  const effectiveScopes = allVerified && lastToken ? [...lastToken.scopes] : [];

  const policies: HoconPeerPolicy[] = edges.map((edge) => {
    const subj = identityByDid.get(edge.toDid);
    return {
      agentName: (subj?.displayName ?? 'unknown_agent').toLowerCase().replace(/[^a-z0-9]+/g, '_'),
      did: edge.toDid,
      domain: subj?.domain ?? edge.token.audienceDomain,
      allowedScopes: edge.verified ? edge.token.scopes : [],
      maxDelegationDepth: edge.token.maxDepth,
      requireVerifiedSignature: true,
      trustAnchorFingerprint: rootIdentity?.fingerprintSha256 ?? 'untrusted',
      allowSubagents: edge.hopIndex < edge.token.maxDepth && edge.verified,
    };
  });

  const hoconTrustBlock = rootIdentity
    ? compileHoconTrustPolicy({
        networkName: input.manifest.neurosanNetworkRef,
        rootIdentity,
        policies,
        crlEndpoint: input.manifest.crlEndpoint,
      })
    : '# Missing trusted root authority';

  return {
    scenarioId: input.scenarioId,
    title: input.title,
    subtitle: input.subtitle,
    overallStatus: allVerified ? 'VERIFIED' : 'REJECTED',
    rootDid: input.trustedRootDid,
    leafDid: lastToken?.subjectDid ?? input.trustedRootDid,
    evaluatedAtMs: input.evaluatedAtMs,
    chainLength: edges.length,
    effectiveScopes,
    edges,
    revocationStatus: anyRevoked ? 'REVOKED' : 'CLEAN',
    crlVerified,
    rejectionSummary,
    hoconTrustBlock,
    manifestSummary: input.manifest,
  };
}

export function decodeUtf8Bytes(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}
