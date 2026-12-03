# Devpost Submission — AttestWeb Studio

## Project Name
**AttestWeb Studio**

## Tagline
Zero-server browser verifier for W3C `did:key` agent identities, ECDSA P-256 attenuated capability chains, CRL revocation, and Neuro-SAN `.hocon` trust matrices.

## Links
- **Live Interactive Web App:** https://cocvn157.github.io/attestweb-studio/
- **GitHub Repository:** https://github.com/cocvn157/attestweb-studio
- **Well-Known Discovery Endpoint:** https://cocvn157.github.io/attestweb-studio/agent-manifest.json
- **Demo Video (MP4):** https://cdn.jsdelivr.net/gh/cocvn157/attestweb-studio@media/attestweb-demo.mp4

---

## Inspiration
As the Open Agentic Web connects orchestrators and specialist agents across organizational boundaries (including Cognizant Neuro-SAN multi-agent meshes), agents increasingly delegate tasks across multiple hops. A single compromised intermediary or misconfigured `.well-known/agent-manifest.json` can silently escalate privileges—turning a `read:analytics` grant into `write:billing.payout`—unless every hop is cryptographically attenuated and verified fail-closed at the edge.

## What It Does
**AttestWeb Studio** is a zero-server, client-side cryptographic trust studio running entirely in the browser via **WebCrypto (`crypto.subtle`) ECDSA P-256** and **SHA-256**:

1. **Interactive Delegation Chain & Scope-Attenuation Graph:** Visualizes multi-hop delegation from `Root Org Authority -> Neuro-SAN Orchestrator -> CRM Specialist Tool -> Browser Edge Verifier -> CRL & Bloom Seal`, with clickable hops and live scope-narrowing indicators.
2. **10-Point Per-Hop Cryptographic Proof Table:** Verifies canonical JSON SHA-256 payload hashes, ECDSA P-256 signatures, `did:key` multicodec JWK bindings, parent-child chain linkage, strict scope attenuation, monotonic TTL narrowing, max delegation depth, audience domain policies, and Root-signed CRL + 256-bit FNV Bloom filter revocation status.
3. **4 Built-In Attack & Verification Scenarios + Live Tamper Simulator:**
   - Valid 3-Hop Cross-Domain Agent Delegation (`VERIFIED`)
   - Privilege Escalation Attack Rejected (`REJECTED`)
   - Revoked Leaf Agent Certificate Blocked (`REJECTED`)
   - Expired Token & Domain Mismatch Guard (`REJECTED`)
   - One-click **Tamper Hop Scope** button to inject `admin:root_override` and watch WebCrypto reject the SHA-256 digest and ECDSA signature immediately.
4. **Neuro-SAN `.hocon` Peer Trust Matrix Compiler & JSON Verifier:** Compiles verified peer trust policies into Neuro-SAN `.hocon` format, inspects `.well-known/agent-manifest.json`, verifies custom pasted delegation bundles, and exports `.hocon`, `.md`, and `.json` artifacts.

## How We Built It
- **Cryptographic Core (`shared/`):** Pure TypeScript modules (`types.ts`, `cryptoAttest.ts`, `scenarios.ts`) powered directly by `globalThis.crypto.subtle` with zero external crypto dependencies.
- **Frontend (`web/`):** React 19 + TypeScript + Vite with bundled IBM Plex Sans & IBM Plex Mono fonts and Lucide icons, styled in a crisp Swiss cryptographic ledger aesthetic.
- **Test Suite (`tests/`):** 46 Vitest unit and scenario tests running against real WebCrypto P-256 keys.

## Challenges We Ran Into
During testing of downstream hops after a failed intermediary hop, we discovered that checking scope attenuation only against the immediate parent's *claimed* scopes allowed Hop 2 to appear locally valid even when Hop 1 had escalated privileges. Propagating `prefixChainVerified` across hops ensured fail-closed invalidation of every downstream hop and prevented unauthorized scopes from leaking into the compiled Neuro-SAN `.hocon` policy.

## Accomplishments That We're Proud Of
- 100% browser-native WebCrypto ECDSA P-256 key generation, W3C `did:key` multicodec derivation, and multi-hop attenuation verification with zero backend servers.
- 46/46 passing Vitest tests (`0` mocked crypto) and clean static `.well-known`-style manifest endpoints served on GitHub Pages.

## What's Next for AttestWeb Studio
- Browser extension / Service Worker middleware mode that automatically intercepts outbound `fetch` requests to agent endpoints, fetches `/.well-known/agent-manifest.json`, and enforces capability attenuation before tool execution.
