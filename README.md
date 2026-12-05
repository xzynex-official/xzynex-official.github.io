# xZynex official configuration distribution

Public GitHub Pages repository for xZynex VPN Tunnel (`one.xzynex.dev`).

## RC14 integration

- Base URL: https://xzynex-official.github.io/configurations/
- The private Android Developer Options publisher signs and uploads encrypted configuration files. This repository must never contain the private app source, PEM private keys, master secret, Firebase service-account JSON, or access tokens.
- Preserve `configurations/public-key.pem`, the existing signed manifest, policy and encrypted groups during migration. Do not reset version history.
- Public configuration drafts share one remote version sequence, regardless of local group name. Targeted configurations have independent recipient-hash namespaces.
- RC14 group publication retains the current global Create Profile policy. Policy-only publication increments the publication revision without replacing the group version or bytes.
- The verifier accepts existing legacy publications and RC12/RC14 unified signed manifests. It checks signatures and encrypted group hashes and sizes, not device access or decrypted content.

## One-time repository settings

Set the Actions repository variable `ONLINE_PUBLIC_KEY_SHA256` to the SHA-256 of the DER SPKI online public key independently obtained from the trusted private developer app. This is a fingerprint, not the Base64 public key or a secret. Verification without the variable checks only the key stored in the repository.

The Firebase notification workflow uses `FCM_SERVICE_ACCOUNT_JSON` as an Actions secret and `FCM_PROJECT_ID` as a variable (default: xzynex-d78d7). Protect the firebase-publication environment and restrict workflow changes. Notification authorization validation does not deliver a message.

## Migration and acceptance

1. Check the existing repository and deployed Pages manifest versions and trusted public key; resolve any discrepancy before publishing.
2. Build and test the private RC14 Android candidate with the existing owner signing identity. Configure Developer Settings once.
3. Verify the compatible Cloudflare Worker in a test environment and retain its prior deployment for rollback. Do not rotate the attestation signing key or modify D1.
4. The owner creates a higher-version signed unified publication using the same privately provisioned master secret as the Worker. Coordinate publication and Worker activation to minimize interruption; older clients cannot unlock master-mode groups.
5. Confirm Pages has deployed the exact signed publication, test actual device authorization and online import, then test independent policy-only changes and notifications.

Do not manufacture a replacement manifest, upload keys or deploy a Worker from this repository. The migration is not complete merely because a validation workflow passes.
