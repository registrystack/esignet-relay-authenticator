# Changelog

## Unreleased

- **BREAKING:** If you used the unreleased `messaging` verifier, move to
  `notifications` with the matching Registry Notifications package and issuer
  grants. See the [migration steps](docs/esignet-configuration.md#upgrading-the-otp-verifier)
  before restarting. Released 0.6.1 did not include this verifier.

- Add a production one-time-code path through Registry Notifications, configured by a
  top-level `notifications` block. The provider reads the person's contact from BREG,
  generates a single-use code and asks Notifications to send it from a reviewed email
  or SMS template. The send runs after the request returns, so known, unknown,
  ineligible, contactless and limited people get the same result and a failed
  send is reported only through the new `provider.WithOperatorSignal` option. One
  BREG lookup reads every requested channel and the first with a valid contact
  is used, email before phone. The relay's stored state depends only on the
  requests received: an admitted request spends its cooldown and hourly budget
  and stores one pending entry, and nothing is refunded. Ten failed verifications
  in an hour, counted only for a requested code, lock a person out until the hour
  ends. Limiter entries are keyed by an HMAC of the identifier. The limiter and
  the pending store are bounded, by `max_tracked_people` and `max_pending_codes`
  (both default 100000), refuse every request when full, and are pruned at most
  once a second. `resend_cooldown_seconds` must be at least three times
  `http.timeout_seconds`. The shipped image logs one fixed line per operator
  event kind. Notifications keeps the
  rendered message for its payload retention period, so database readers,
  backups and the email or SMS provider can see a live code during its validity.
- Add `examples/notifications-otp`, a Notifications package with an email template, an SMS
  template, their sender profiles and an access profile for this client.
- Share the challenge handling between the Mailpit and Notifications verifiers, and
  let the token client serve more than one resource. The Mailpit demo behaves as
  before.
- Reject a send request for a channel the deployment does not offer as an invalid
  request instead of an unavailable error.

## 0.6.1 (2026-10-01)

- Restore BREG OTP sign-in on the eSignet 2.0.0 GA host. The bundled
  `flow-breg-otp` now runs `eSignetTransactionIDExecutor` immediately after
  `START`, as the upstream flows do. GA no longer stores the transaction id
  returned by `SendOTP`, so 0.6.0 rejected every verification before reaching
  BREG and reported invalid credentials (`FET-1005`).
- Add a flow regression requiring the seed before any task on every path, and
  an adapter regression binding the challenge, account check and attribute
  retrieval to the host-seeded id.
- Document that the `individual_id` client claim allowlist entry is host-wide,
  so a deployment that must never release it relies on its provider claim map.

## 0.6.0 (2026-09-29)

- Rebase the provider and companion UI onto eSignet `v2.0.0` GA at
  `db528423dac7898ad546cb7b2f5f867a949676a7` and its embedded Thunder backend
  `v0.0.0-20260825062603-12f517c43840`, with verified archive and module checksums.
- Retain the Thunder RSA JWK algorithm backport, adapted to GA's explicit key
  IDs and provider algorithm API. Preserve supported RSA signing algorithms
  and the RS256 fallback when no algorithm is supplied.
- Re-port the BREG factory registration and fresh-consent wiring to the GA
  constructors. Keep the claim allowlist and log-privacy hunks unchanged; no
  eSignet behavior hunk is dropped. The adapter contributes no external signing
  certificates because eSignet owns BREG UserInfo signing.
- Preserve empty consent through GA engine timeouts with a separate focused
  Thunder patch and executor regression, keeping `individual_id` disclosure
  conditional on the user's sharing decision.
- Preserve the UI's English fallback and reviewed dependency updates. Drop the
  DOMPurify 3.4.11-to-3.4.13 portion already present in GA, retaining the update
  to 3.4.15 and verifying the resulting dependency lock checksum.
- Freeze two public synthetic `registry-psut-v1` golden vectors computed at
  v0.5.0, including JSON escaping of `<`, `&` and U+2028. Pairwise subject
  derivation and consented `individual_id` release remain unchanged.

## 0.5.0 (2026-09-14)

- Add an optional companion OIDC UI image from the same pinned eSignet source,
  with an English default, reviewed dependency updates, upstream notices and a
  same-origin proxy restricted to public identity routes. The nonroot runtime
  excludes plugin downloads and query values from access logs.
- Extend candidate and release exports with a separate UI OCI archive, source
  metadata, checksum and attestation. Verify UI routing and the locked production
  dependencies before publication.

## 0.4.0 (2026-09-14)

- Replace the Registry Mint-specific client configuration with an
  issuer-neutral `token_client` using explicit assertion audience, resource,
  scopes, client identity, and key identity. The retired `mint` key is rejected
  rather than aliased.
- Add an opt-in synthetic Mailpit challenge verifier through the existing
  challenge interface. Challenges are bound to the identifier and transaction,
  expire after five minutes, permit at most five attempts, and cannot be reused.
  The pending challenge store is bounded; stored codes are hashed. The verifier
  is disabled by default and does not supply production OTP delivery.

Migrate the former `mint` configuration to `token_client` before upgrading.
The governed BREG lookup, subject continuity and consent contracts are unchanged.

## 0.3.0 (2026-09-09)

This breaking release replaces the unused Java/Maven authenticator with a
native Go provider integrated into the pre-release eSignet 2.0.0 source at
`df0d0e771dae16eb2597b8e5b5dc65e70baa7f86`.

- BREG is the supported backend. A fixed governed lookup and explicit projection
  replace Relay calls; Relay support is deferred.
- Challenge verification precedes account lookup. Fresh consent gates all
  demographic disclosure, including empty and restored flow states.
- Stable pairwise subjects, bounded Mint private-key JWT authentication, and
  JSON-safe encrypted host flow state replace custom KYC tokens.
- eSignet owns signed and encrypted UserInfo. A minimal reviewed source patch
  registers BREG, installs fresh consent, admits two required claim names, and
  redacts OAuth query/referrer values from host access logs.
- Strict YAML and mounted secret files replace Spring properties, signing
  keystores and JAR injection. A synthetic OTP verifier is explicitly opt-in;
  production verification is supplied through the Go interface.
- Verifier cancellation and timeouts preserve dependency-unavailable outcomes.
- The Go module and image source now use the `registrystack` organization.
- Go 1.26.8 and the compatible `golang.org/x/text` 0.39.0 patch are pinned for release validation and builds.
- The CGO-disabled service uses a minimal static distroless runtime. PKCS12 is supported; PKCS11 requires a separate CGO-enabled build.
- Candidate build tooling exports Linux amd64 and arm64 OCI images with pinned
  inputs, source metadata, checksums, SBOM and provenance. Local image loading
  and a matching Solmara BREG journey are documented.

No backwards compatibility with the Java configuration is provided. Historical
release tags and published artifacts remain unchanged. This release does not
deploy hosted services or implement production OTP delivery,
enrollment, wallet login or identity assurance.
