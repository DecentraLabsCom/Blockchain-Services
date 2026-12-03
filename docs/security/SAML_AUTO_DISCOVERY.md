# SAML metadata discovery and signature validation

`SamlValidationService` validates the XML signature before exposing identity
attributes to the initial institutional session exchange. Check-in and intent
flows consume the resulting backend-owned credential rather than the raw SAML
assertion. The service discovers signing certificates from IdP metadata; it is
not an IdP registry or a replacement for the gateway network boundary.

## Assertion/signature binding

The validator accepts one SAML 2.0 `Assertion` and, when present, exactly one
XML-DSig `Signature` directly attached to that assertion. The signature must
contain exactly one reference, and that reference must be `#<Assertion.ID>`.
Duplicate XML IDs, multiple assertions, signatures outside the assertion and
multiple signatures are rejected before identity attributes are exposed. The
issuer, `NameID` and consumed attributes are then read only from that same
assertion subtree; no document-wide fallback is used.

This closes the XML Signature Wrapping / signed-node confusion class addressed
by this boundary. After signature verification the backend also requires
non-expired `Conditions` and bearer `SubjectConfirmationData`, including a
non-empty `AudienceRestriction`, an absolute `Recipient`, and (when a complete
SAML `Response` is supplied) matching `InResponseTo`/`Destination` values.
Configure `saml.validation.expected-audience` and
`saml.validation.expected-recipient` when the backend is used as a direct SAML
consumer. The Marketplace callback has the original AuthnRequest context and
enforces the configured SP audience, callback recipient, condition windows and
one-time transaction/assertion identifiers before creating a session.

## Effective trust model

The packaged `application.properties` sets `saml.idp.trust-mode=any` unless `SAML_IDP_TRUST_MODE` is supplied. That is convenient for development, but production deployments should use `whitelist` and configure `saml.trusted.idp`. In whitelist mode every permitted issuer must also have its own `saml.idp.metadata.override` entry; a global override or an assertion-provided URL does not satisfy this requirement. Startup validation rejects an incomplete map.

```mermaid
flowchart TD
    A[Base64 SAML assertion] --> B[Parse XML with XXE protections]
    B --> C[Read Issuer]
    C --> D{trust-mode}
    D -->|whitelist| E{Issuer in saml.trusted.idp?}
    D -->|any| F[Continue with issuer as trust anchor]
    E -->|no| R[Reject]
    E -->|yes| F
    F --> G[Resolve metadata URL]
    G --> H[Validate URL and network target]
    H -->|blocked| R
    H --> I[Fetch metadata]
    I --> J[Extract X.509 signing certificates]
    J --> K{Certificate cache hit?}
    K -->|no| L[Cache by issuer, max 500 entries]
    K -->|yes| M[Use cached certificates]
    L --> N[Verify ds:Signature]
    M --> N
    N -->|invalid| R
    N --> O[Extract PUC and attributes]
    O --> P[Return validated attributes]
```

## Resolution order

For an assertion with issuer `I`, the service resolves the metadata URL in this order:

1. `saml.idp.metadata.override` map entry for `I`.
2. In `any` mode only, the optional global `saml.idp.metadata.url` property.
3. In `any` mode only, `AuthnContext/AuthenticatingAuthority` when it looks like a metadata endpoint.
4. In `any` mode only, an `Extensions/MetadataURL` element.

The whitelist path is therefore deterministic: the issuer is allowed only when
its configured metadata URL is present and its downloaded signing certificate
can be validated. No inline certificate, legacy IdP URL construction or
trust-all metadata fallback is used.

Metadata transport rejects non-HTTPS URLs unless `saml.metadata.allow-http=true`, and blocks loopback, private, link-local and cloud-metadata targets. HTTP timeouts are configured under `saml.metadata.http.*`.

## Certificate cache and rotation

Certificates are cached in memory by issuer in a bounded `ConcurrentHashMap`
(maximum 500 issuers). A snapshot is reused only while its metadata URL matches
and it is younger than `saml.metadata.certificate-cache-ms` (default five
minutes). The scheduled readiness refresh also downloads every whitelisted
issuer and publishes a new snapshot. If a signature fails, the validator evicts
that issuer and performs one forced refresh before it rejects the assertion.

The cache is not shared between instances. A process restart or
`clearCertificateCache()` also forces refresh. Plan signing-key rotation with
the metadata refresh/readiness state in mind; do not assume a stale snapshot is
valid indefinitely.

## Configuration

```properties
# Production baseline: every issuer in this map needs a matching metadata URL.
saml.idp.trust-mode=whitelist
saml.trusted.idp={'uned':'https://idp.uned.es','ucm':'https://idp.ucm.es'}

# Required issuer-specific metadata overrides in whitelist mode
saml.idp.metadata.override={'https://idp.uned.es':'https://idp.uned.es/metadata','https://idp.ucm.es':'https://idp.ucm.es/metadata'}
saml.idp.metadata.url=

# Optional per-issuer TLS profile; default is modern. Supported values are
# modern, compatibility, and legacy-rsa.
saml.idp.metadata.tls-profile={'https://legacy-idp.example':'compatibility'}

# Optional direct-backend SP binding (the Marketplace callback always checks
# its own NEXT_PUBLIC_SAML_SP_* values before forwarding the assertion).
saml.validation.clock-skew-ms=60000
saml.validation.expected-audience=https://marketplace.example/api/auth/sso/saml2/metadata
saml.validation.expected-recipient=https://marketplace.example/api/auth/sso/saml2/callback

# SIR2/RedIRIS FPP example. Use legacy-rsa only for an endpoint that requires
# the TLS_RSA_WITH_AES_256_CBC_SHA256 cipher suite.
# saml.idp.metadata.tls-profile={'https://fpp.sir2.rediris.es/es.decentralabs.marketplace/idp':'legacy-rsa'}

# Metadata transport hardening
saml.metadata.allow-http=false
saml.metadata.http.connect-timeout-ms=5000
saml.metadata.http.read-timeout-ms=10000
saml.metadata.http.call-timeout-ms=15000
saml.metadata.certificate-cache-ms=300000
saml.metadata.refresh.interval-ms=30000
saml.metadata.refresh.initial-delay-ms=0
```

The readiness probe includes `samlMetadata` and reads the last background
metadata snapshot. Each refresh validates every issuer independently, publishes
certificate fingerprints for the authentication cache, and reports `DEGRADED`
when only part of the whitelist is unavailable. Check
`GET /actuator/health/readiness` after changing the map. The setup scripts merge
new issuer overrides from the template into an existing
`blockchain-services/.env` without replacing operator-defined values.

The `legacy-rsa` profile is intentionally issuer-specific and restricted to
TLS 1.2 with `TLS_RSA_WITH_AES_256_CBC_SHA256`. It exists for old metadata
servers such as the SIR2/RedIRIS FPP endpoint and must not be used as a global
default. Java 21.0.10 and later disable `TLS_RSA_*` by default. In the Docker
deployment, the entrypoint generates an appended `java.security.properties`
override before starting the JVM when this profile is selected. It removes
only that wildcard from `jdk.tls.disabledAlgorithms`; all other
disabled-algorithm restrictions remain in force. Non-container launches retain
the application-level fallback.

## Required identity data and failure modes

Signature verification happens before attributes are returned. The service then derives the stable PUC from `eduPersonPrincipalName` and/or `eduPersonTargetedID`, and resolves institution affiliation from `schacHomeOrganization`, scoped affiliation or email. Missing issuer, an untrusted issuer, blocked metadata, absent certificates, invalid signatures or missing PUC identity are authentication failures.

Institution domains are resolved to their registrable domain using public-suffix
data before the backend compares the SAML identity with Marketplace's institution
key. A department subdomain such as `dept.example.edu` therefore uses the
institution key `example.edu`.

The service is used by `POST /auth/saml/session` to validate the fresh SAML
assertion during the Marketplace callback and issue the backend-owned
institutional session credential. Reservation, intent, cancellation, check-in
and access endpoints consume that credential and do not parse or accept the raw
SAML assertion.
