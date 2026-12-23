# PKI, API Gateway AI Controls & Workload Identity

> Cost-control note: Azure API Management (APIM) and AKS/SPIRE resources in `rg-phase4-lab` were torn down after testing to protect Azure credits; this document captures the policy, architecture, and test notes.

## 1. Public Key Infrastructure (PKI) & Certificate Chains
- **Chain of Trust:** Leaf certificate (server/client identity) -> Intermediate CA (isolates Root CA offline) -> Root CA (self-signed trust anchor).
- **TLS vs. mTLS:** Standard TLS authenticates only the server to the client; Mutual TLS (mTLS) requires both sides to present valid X.509 certificates signed by trusted CAs.
- **Verification Checklist:** Check issuer chain, validity window (`NotBefore` / `NotAfter`), Subject Alternative Name (SAN), Extended Key Usage (`serverAuth` / `clientAuth`), and revocation status (CRL / OCSP).

## 2. Azure API Management (APIM) AI Gateway Policy Pattern
Enforces Entra ID JWT validation before forwarding traffic to an LLM backend, then caps token consumption per consumer or subscription to prevent abuse and cost spikes:
- Test verification on `apim-secops-lab-01` (post-teardown): `401 Unauthorized` without a token transitioned to `404 Resource Not Found` with a valid Bearer token (`validate-jwt` accepted, `httpbin.org/chat/completions` path miss; Trace UI showed a warning).
