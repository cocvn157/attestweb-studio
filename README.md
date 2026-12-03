# AttestWeb Studio

**Browser-Native Agent Identity, Cryptographic Capability Delegation & `.well-known/agent-manifest.json` Trust Verifier for the Open Agentic Web**

- **Live Studio:** https://cocvn157.github.io/attestweb-studio/
- **Discovery Manifest:** https://cocvn157.github.io/attestweb-studio/agent-manifest.json
- **Neuro-SAN Reference Mesh:** https://cocvn157.github.io/attestweb-studio/attestweb_trust.network.json
- **Demo Video (HD MP4):** https://cdn.jsdelivr.net/gh/cocvn157/attestweb-studio@media/attestweb-demo.mp4
- **License:** MIT (`2026 Luu Quoc Trung (@cocvn157)`)

---

## What AttestWeb Studio Solves

When multi-agent networks delegate tasks across organizational boundaries—for example, a Root Organization Authority delegating to a Cognizant Neuro-SAN Orchestrator, which delegates to a partner CRM Specialist Tool and a Browser Edge Verifier—traditional bearer API keys fail silently:

1. **Unchecked privilege escalation:** A downstream orchestrator holding `read:analytics` can attempt to pass `write:billing.payout` or `admin:keys` to a sub-agent.
2. **Stale or revoked certificates:** Compromised leaf agents keep executing until central API tokens expire.
3. **Opaque cross-domain trust:** Browser clients cannot verify `.well-known/agent-manifest.json` identities or compile peer trust policies for Neuro-SAN without trusting a centralized verification backend.

**AttestWeb Studio** runs **100% client-side in the browser** using standard **WebCrypto (`crypto.subtle`) ECDSA P-256 + SHA-256** and W3C `did:key` derivation (`0x1200` P-256 multicodec + Base58BTC).

---

## Core Capabilities

- **Real WebCrypto ECDSA P-256 Key & `did:key` Engine (`shared/cryptoAttest.ts`):**
  - Generates real P-256 keypairs, exports canonical JWKs, computes deterministic SHA-256 fingerprints, and derives W3C `did:key:z...` identifiers.
  - Uses constant-time hex comparison (`constantTimeEqualHex`) and deterministic recursive canonical JSON (`canonicalizeJson`) before hashing/signing.
- **Multi-Hop Attenuated Capability Delegation Verifier:**
  - Enforces 10 per-hop cryptographic & policy invariants: SHA-256 canonical payload integrity, ECDSA P-256 signature verification, issuer `did:key` binding, parent-child chain linkage, upstream hop validity propagation, strict scope attenuation (blocking verb escalation and unauthorized wildcards), active TTL window, monotonic child-within-parent expiry, max delegation depth narrowing, domain policy matching, and Root-signed CRL + 256-bit FNV Bloom filter revocation checks.
- **4 Live Interactive Scenarios & Tamper Simulator (`shared/scenarios.ts`):**
  1. **Valid 3-Hop Cross-Domain Agent Delegation** (`VERIFIED`)
  2. **Privilege Escalation Attack Rejected** (`REJECTED` — valid signature from rogue orchestrator, blocked by strict scope attenuation)
  3. **Revoked Leaf Agent Certificate Blocked** (`REJECTED` — caught by Root-signed CRL + Bloom filter)
  4. **Expired Token & Domain Mismatch Guard** (`REJECTED` — expired TTL and unauthorized mirror domain)
  - Plus live **Tamper Hop Scope** injection, custom JSON bundle verification, and Markdown/JSON/HOCON exports.
- **Neuro-SAN `.hocon` Peer Trust Matrix Compiler:**
  - Compiles verified attenuated scopes, `trust_anchor_sha256`, `max_delegation_depth`, `allow_subagents`, and `crl_endpoint` rules directly into a Cognizant Neuro-SAN `.hocon` configuration block.

---

## Architecture

```text
agentic-web-entry4/
├── shared/
│   ├── types.ts              # AgentIdentity, CapabilityToken, DelegationEdge, RevocationList, TrustAuditResult
│   ├── cryptoAttest.ts       # WebCrypto ECDSA P-256, did:key, scope attenuation, CRL Bloom, HOCON compiler
│   └── scenarios.ts          # 4 live trust scenarios, tamper simulator, JSON verifier, Markdown exporter
├── web/
│   ├── public/
│   │   ├── agent-manifest.json
│   │   └── attestweb_trust.network.json
│   └── src/
│       ├── App.tsx
│       └── components/
│           ├── DelegationGraph.tsx
│           ├── ProofTable.tsx
│           └── HoconManifestPanel.tsx
└── tests/
    ├── cryptoAttest.test.ts  # 26 cryptographic & policy primitive tests
    └── scenarios.test.ts     # 20 end-to-end scenario, tamper & export tests
```

---

## Local Development & Verification

```bash
npm install
npm run typecheck
npm test
npm run build
```

All cryptographic tests run against real `globalThis.crypto.subtle` ECDSA P-256 keys (zero mocked cryptography).

---

## Credits

- Built by **Luu Quoc Trung (`@cocvn157`)** for the **Open Agentic Web Challenge** by Cognizant.
- UI design craft guided by [unslop](https://heydamir.design/unslop) by Damir Sokolovsky (`@heydamir`), licensed under CC BY 4.0.
