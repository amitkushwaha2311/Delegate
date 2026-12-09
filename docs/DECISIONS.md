# Architecture decisions

1. **Deterministic policy enforcement:** AI proposes actions; a deterministic engine authorises or rejects them.
2. **Least privilege:** Child delegations must attenuate capabilities and cannot outlive parents.
3. **No production security claims:** Local HMAC is only a runnable development adapter.
4. **Chain remains conditional:** Base Sepolia is a proposed EVM testnet, pending confirmation that the selected Soulverse DID/REV integration supports the required network.
5. **Privacy:** Do not put personal data, prompts, credentials or secret material on-chain. Anchor hashes/status only.
