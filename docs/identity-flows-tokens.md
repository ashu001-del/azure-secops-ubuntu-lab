# Identity Flows, SAML & JWT Token Claims

## 1. Core Protocols & Flows
- **Authorization Code + PKCE (OIDC / OAuth 2.0):** Used for interactive user sign-ins (SPAs, mobile, CLI) where MFA and Conditional Access apply. PKCE prevents authorization code interception without storing a client secret on the client.
- **Client Credentials (OAuth 2.0):** Used for non-interactive machine-to-machine or CI/CD workloads (similar to federated OIDC trust with `gh-oidc-terraform-lab`). No user context is present.
- **On-Behalf-Of (OBO):** Used when a user signs into a frontend/API and that middle-tier API exchanges the incoming token for a downstream token to call another API while preserving caller identity for auditing.
- **SAML 2.0:** XML-based enterprise SSO protocol commonly used for legacy or SaaS federation assertions, compared with OIDC/OAuth 2.0 JSON tokens for modern APIs and SPAs.

## 2. JWT Claims to Inspect
| Claim | Meaning | Security / Interview Check |
|---|---|---|
| `aud` | Audience (intended API or resource) | Prevents token confusion/replay against the wrong API. |
| `scp` | Delegated scopes (user permissions) | Present in user-delegated flows; verify least-privilege scopes. |
| `roles` | App roles (service/app permissions) | Present in app-only (Client Credentials) or role-assigned tokens. |
| `iss`, `exp`, `nbf` | Issuer, expiration, not-before | Confirms Entra tenant issuer and short token lifetime. |

## 3. Safe PowerShell JWT Payload Decoder (No Prod Secrets)
> Never paste live production tokens or secrets into Git or screenshots.

```powershell
function Decode-JwtPayload {
    param([Parameter(Mandatory = $true)][string]$Token)

    $parts =$Token.Split('.')
    if ($parts.Count -lt 2) { throw "Invalid JWT format." }

    $payload =$parts[1].Replace('-', '+').Replace('_', '/')
    switch ($payload.Length % 4) {
        2 { $payload += '==' } 3 {$payload += '=' }
    }

    $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload))$json | ConvertFrom-Json
}
```
