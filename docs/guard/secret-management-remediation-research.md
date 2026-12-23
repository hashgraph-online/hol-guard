# Secret Management Remediation Research Notes

These notes capture the external patterns used by the remediation PRD. They are design inputs, not claims
that HOL Guard already implements each capability.

## Patterns worth adopting

| Platform or product | Pattern | Implication for Guard |
| --- | --- | --- |
| HashiCorp Vault | Agent caching keeps leased secrets client-side, renews them, and evicts them on expiry or revocation. Response wrapping returns a single-use token and metadata instead of the original value. | Keep provider values resident, bind leases to one operation, make stale and revoked states explicit, and provide single-use bindings. |
| AWS Secrets Manager | `GetSecretValue` supports version selectors, KMS decryption, CloudTrail auditing, and client-side caching. Request parameters must not contain sensitive data. | Bind approvals to an explicit version, keep provider credentials separate, and emit metadata-only audit events. |
| Google Secret Manager | Least-privilege IAM, workload identity, version numbers, data-access audit logs, and warnings against environment or filesystem delivery are first-class guidance. | Prefer workload identity, avoid `latest` for pinned workflows, and make env delivery an explicit reviewed sink. |
| Bitwarden Secrets Manager | Machine accounts scope non-human access to projects and secrets, issue access tokens, and retain machine-account event logs. | External providers need scoped connection identities, read-only defaults, expiry, and access history. |
| Doppler | Service tokens can be read-only and scoped to one project/config, can expire or be revoked, and the product warns that environment injection can have process-level hazards. | Make scope and revocation part of the provider contract. Clear unsafe environment names and prefer a more contained sink where possible. |
| macOS Keychain | Generic-password items use encrypted OS storage, service/account lookup, access controls, and optional user presence. | Use platform storage for the wrapping key and require explicit access behavior for locked or denied states. |
| Windows credential APIs | Credentials are associated with the user logon context and should be discarded promptly without logging. | Use per-user storage, zeroization, and no silent file fallback. |
| Playwright | Authentication state files contain cookies, headers, local storage, and possibly IndexedDB. The documentation warns they can impersonate an account and must stay local. | Never use browser profile or storage-state files as the secret broker. Keep browser input ephemeral. |
| Chrome DevTools Protocol | CDP is a high-privilege trusted protocol. `Runtime.evaluate` can return objects by value, and input methods can insert text into a page. | Mediate only owned browser targets, avoid value-returning evaluation for secret input, and bind target, origin, and field. |

## Security conclusions

### Egress has two meanings

There is a meaningful distinction between preventing a value from reaching the model or Guard telemetry and
preventing the intentionally authorized target from sending it elsewhere. The former is enforceable by keeping
the value in the resident and a bounded sink. The latter needs a network-disabled sandbox, a Guard-owned egress
broker, or an origin and form-action policy. A browser page must see a password when the user asks Guard to fill
the password, so browser acceptance tests must record that authorized submission separately from forbidden egress.

### End-to-end encryption must be scoped

An operating-system keychain protects storage and key access on the local device. A Secure Enclave protects a
wrapping key or cryptographic operation and is not a general-purpose vault for arbitrary secret strings. The
practical design is a random data-encryption key, wrapped by a platform-protected key, with AEAD ciphertext and
associated data binding the record identity. The provider and target may still see the value at their deliberate
endpoints. Guard Cloud and the model do not need to see it.

### Provider simplicity must come from constraints

The easiest provider contribution is a generated manifest, typed connection, bounded HTTPS transport,
response-pointer declaration, synthetic fixture, and conformance test. Arbitrary provider scripts are easier to
start but expand the trust boundary, create egress ambiguity, and make review non-repeatable. A small typed surface
with a simulator is simpler for a sponsor to support and safer for Guard to maintain.

### Browser state is a secret

Cookies, headers, IndexedDB, local storage, and profile files can impersonate an account. A browser integration
must therefore treat secret input as a one-use capability rather than a browser-state export. The CDP connection
itself is a privileged authority and must be owned or mediated by Guard.

## Source references

- [Vault Agent caching](https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent/caching)
- [Vault Agent templates](https://developer.hashicorp.com/vault/docs/agent-and-proxy/agent/template)
- [Vault response wrapping](https://developer.hashicorp.com/vault/docs/concepts/response-wrapping)
- [AWS Secrets Manager GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html)
- [AWS Secrets Manager best practices](https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html)
- [Google Secret Manager best practices](https://docs.cloud.google.com/secret-manager/docs/best-practices)
- [Google Secret Manager audit logging](https://docs.cloud.google.com/secret-manager/docs/audit-logging)
- [Bitwarden machine accounts](https://bitwarden.com/help/machine-accounts/)
- [Doppler service tokens](https://docs.doppler.com/docs/service-tokens)
- [Doppler secret access guidance](https://docs.doppler.com/docs/accessing-secrets)
- [Apple Keychain Services](https://developer.apple.com/documentation/security/keychain-services)
- [Apple access control lists](https://developer.apple.com/documentation/security/access-control-lists)
- [Apple Secure Enclave](https://developer.apple.com/documentation/Security/protecting-keys-with-the-secure-enclave)
- [Windows credential handling](https://learn.microsoft.com/en-us/windows/win32/SecBP/handling-passwords)
- [Playwright authentication](https://playwright.dev/docs/auth)
- [Playwright storage and authentication](https://playwright.dev/agent-cli/commands/storage)
- [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/)
- [Chrome DevTools Protocol input](https://chromedevtools.github.io/devtools-protocol/tot/Input/)
