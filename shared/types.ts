export type AgentRole = 'root-authority' | 'orchestrator' | 'specialist' | 'verifier';

export interface AgentIdentity {
  did: string;
  displayName: string;
  domain: string;
  role: AgentRole;
  publicKeyJwk: JsonWebKey;
  fingerprintSha256: string;
  createdAt: string;
}

export interface AgentKeyBundle {
  identity: AgentIdentity;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface CapabilityTokenPayload {
  tokenId: string;
  issuerDid: string;
  subjectDid: string;
  audienceDomain: string;
  scopes: string[];
  issuedAtMs: number;
  expiresAtMs: number;
  maxDepth: number;
  hopIndex: number;
  parentTokenId: string | null;
  nonce: string;
}

export interface CapabilityToken extends CapabilityTokenPayload {
  payloadHashHex: string;
  signatureB64Url: string;
}

export interface HopVerificationChecks {
  payloadHashValid: boolean;
  signatureValid: boolean;
  issuerKeyMatchesDid: boolean;
  chainLinkValid: boolean;
  scopeAttenuated: boolean;
  timeBounded: boolean;
  expiryWithinParent: boolean;
  depthWithinLimit: boolean;
  domainAuthorized: boolean;
  notRevoked: boolean;
}

export interface DelegationEdge {
  edgeId: string;
  fromDid: string;
  toDid: string;
  hopIndex: number;
  token: CapabilityToken;
  verified: boolean;
  checks: HopVerificationChecks;
  failureReasons: string[];
}

export interface RevocationList {
  crlId: string;
  issuerDid: string;
  updatedAt: string;
  revokedTokenIds: string[];
  revokedDids: string[];
  bloomBitSize: number;
  bloomHex: string;
  crlSignatureB64Url: string;
}

export interface HoconPeerPolicy {
  agentName: string;
  did: string;
  domain: string;
  allowedScopes: string[];
  maxDelegationDepth: number;
  requireVerifiedSignature: boolean;
  trustAnchorFingerprint: string;
  allowSubagents: boolean;
}

export interface DelegationPolicyRule {
  maxDepth: number;
  requireAttenuation: boolean;
  requireCrlCheck: boolean;
  signatureAlgorithm: 'ECDSA-P256-SHA256';
  allowedDomains: string[];
}

export interface AgentManifestDocument {
  schemaVersion: '1.0.0';
  agentDid: string;
  name: string;
  domain: string;
  trustAnchorDid: string;
  publicKeyJwk: JsonWebKey;
  fingerprintSha256: string;
  supportedCapabilities: string[];
  neurosanNetworkRef: string;
  delegationPolicy: DelegationPolicyRule;
  crlEndpoint: string;
  manifestSignatureB64Url: string;
}

export interface TrustAuditResult {
  scenarioId: string;
  title: string;
  subtitle: string;
  overallStatus: 'VERIFIED' | 'REJECTED';
  rootDid: string;
  leafDid: string;
  evaluatedAtMs: number;
  chainLength: number;
  effectiveScopes: string[];
  edges: DelegationEdge[];
  revocationStatus: 'CLEAN' | 'REVOKED';
  crlVerified: boolean;
  rejectionSummary: string[];
  hoconTrustBlock: string;
  manifestSummary: AgentManifestDocument;
}

export interface ScenarioDataset {
  id: string;
  label: string;
  description: string;
  expectedStatus: 'VERIFIED' | 'REJECTED';
  identities: AgentIdentity[];
  trustedRootDid: string;
  tokens: CapabilityToken[];
  revocationList: RevocationList;
  manifest: AgentManifestDocument;
  evaluatedAtMs: number;
}
