# Research baseline — information cutoff: 1 December 2026

This is the research baseline used for the Round 1 DELEGATE-X concept. Verify current versions again before implementation because standards and SDKs change.

## Primary sources

1. **Google Agent Payments Protocol (AP2), v0.2**
   - Specification: https://github.com/google-agentic-commerce/AP2/blob/main/docs/ap2/specification.md
   - Google announced AP2 on 16 September 2025 and transferred it to the FIDO Alliance on 28 April 2026.
   - AP2 defines Checkout and Payment Mandates and supports human-present and human-not-present payment flows.
   - Implication: DELEGATE-X must not claim to invent agent payment mandates. The proposed focus is general-purpose, multi-hop agent delegation and runtime authorization beyond a payment-only workflow.

2. **ERC-8004 — Trustless Agents**
   - Specification: https://ercs.ethereum.org/ERCS/erc-8004
   - Defines Identity, Reputation and Validation registries.
   - Implication: DELEGATE-X should integrate with or complement agent identity registries, not claim that agent registration is new.

3. **UCAN v1.0**
   - Specification: https://github.com/ucan-wg/spec
   - Defines delegation, invocation, promise and revocation; describes capability attenuation and least-authority recommendations.
   - Implication: use UCAN as a reference and implement a clearly scoped subset only after checking exact semantics. Do not claim UCAN itself is missing revocation or attenuation.

4. **W3C Verifiable Credentials Data Model v2.0**
   - Recommendation: https://www.w3.org/TR/vc-data-model/
   - Standard issuer-holder-verifier model for tamper-evident claims.
   - Implication: use VC for portable claims about agent/controller identity or organisational affiliation where appropriate.

5. **Soulverse specifications**
   - Whitepapers and specifications: https://www.soulverse.world/whitepapers
   - Publicly listed specifications include did:soul, REV Protocol v1.0, trust-score computation, Soulwrapper and Soulbridge.
   - Implication: inspect the actual hackathon SDK and test DID resolution, credential verification, REV calls and supported networks before claiming integration.

6. **Published Soulverse TypeScript SDK**
   - Package: https://www.npmjs.com/package/@soulverse-sdk/sdk
   - Public package documentation describes biometric identity and identity/session APIs.
   - Implication: public npm documentation alone does not establish that all whitepaper features are exposed through this package. Request the hackathon SDK/API access and verify.

## Architecture decisions

- AI proposes tasks; deterministic code makes authorization decisions.
- Each child delegation must attenuate the parent's capability set and must not outlive the parent.
- Every action check verifies actor, chain, capability, expiry and revocation.
- Sensitive actions require human confirmation.
- No real funds, production credentials, seed phrases or personal data on-chain.
- Base Sepolia is a proposed EVM testnet for the initial Solidity registry, not a confirmed Soulverse-supported network. Final chain selection is blocked on DID/REV compatibility testing.

## Claims we must avoid

- Do not claim DELEGATE-X invented agent identity, capability delegation, attenuation, revocation or payment mandates.
- Do not claim that a valid DID proves an agent is safe or that an AI model is trustworthy.
- Do not claim Soulverse integration is complete before running the official SDK.
- Do not claim Base Sepolia compatibility with did:soul until tested.
- Do not describe the HMAC development adapter as decentralized or production-secure.
