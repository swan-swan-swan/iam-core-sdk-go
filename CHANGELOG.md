# Changelog

All notable changes follow [Semantic Versioning](https://semver.org/).

## Unreleased

## v3.9.0

- Fix strict decoding of IAM Core v1.13.5 catalog responses and optional domain names in `management/catalog`. Use keyed literals for extended response structs.
- Add optional domain display names for v3/v4 registration and heartbeat digests.

## v3.8.1

- Reuse a valid concurrent BFF session touch after a version conflict, including on the final write attempt. This prevents spurious session unavailability when a page loads multiple resources at once.
- Revalidate the latest session and token expiry before returning credentials. Keep per-request authorization and bounded retries for conflicts without an idle extension.

## v3.8.0

- Add opt-in ClassifiedRouteSpec and ClassifiedRegistry APIs for explicit FullAccess, ReadOnlyAccess and CardAccess declarations.
- Export and register Manifest v4 with deterministic five-field routes and policy-class validation, without automatic fallback.
- Preserve existing four-field public types, constructors, Manifest v3 JSON/digests and Registrar authentication behavior.
- Keep the Go module at /v3; using Manifest v4 requires compatible IAM support and a separately approved application migration.

## v3.7.0

- Support explicitly non-expiring Service Account API Keys with never_expires=true and expires_at=null.
- Keep finite-key responses from older IAM versions compatible; reject missing or contradictory expiry metadata.
- Expose verified NeverExpires in AuthContext without changing user Token/Session expiry or per-request online authorization.

## v3.6.0

- Add direct APIKeySource business authentication with online identity resolution and per-request PDP.
- Add Management API Key transport without OAuth token exchange; preserve user and Registrar boundaries.
- Coordinate Server and consumer rollout; expired/revoked keys and malformed/redirected responses fail closed.
- Validate six affected packages with focused tests/race/vet plus example builds; no live integration or deployment.

## v3.5.0

- Add injected Registrar credentials for HTTPS Basic Catalog registration and heartbeat, independent of Service Accounts and OAuth token issuance.
- Keep Manifest v3, deployment-generation fencing and hash validation unchanged.
- Reject mixed credentials; retain safe HTTP status diagnostics without response bodies or secrets.
- Deprecate Config.Tokens for Catalog (remove in next major); explicit old-server compatibility only, never automatic fallback. Coordinate IAM Core and consumers before switching authentication.

## Unreleased

## v3.4.0

### HTTP Catalog deployment generation

- Added a monotonic deployment generation and canonical Manifest hash to full Catalog sync and heartbeat requests.
- Rejects stale or conflicting generations without automatic re-registration, preventing old replicas from replacing a newer published Catalog.
- Requires consumers to provide a new generation for each deployment and rollback after IAM Core Server supports the v3.4.0 protocol.

## v3.3.0

### HTTP Catalog registration heartbeat

- Added host-managed Catalog registration heartbeats after a successful full sync, using the
  existing injected `TokenSource` and a cancellable context.
- Re-registers the full Manifest when the server reports a Catalog hash conflict, and retries
  other transient heartbeat failures with bounded backoff.
- Exposes heartbeat health so consumers can detect failed renewal. Requires an IAM Core Server
  with the registration heartbeat endpoint; consumers start `RunHeartbeat(ctx)` after `Sync`.

## v3.2.0

### Notification contact directory

- Added `management/userdirectory` for minimal active-user search and explicit subject validation
  without exposing contact details, organization data, roles, or Service Accounts.
- Added `management/notificationcontacts` to resolve only the requested `email|sms|feishu_app`
  destinations for explicit IAM subjects while preserving per-channel unavailability.
- Kept token acquisition and refresh in the consuming service through the existing injected
  Management `TokenSource`; directory clients neither cache contacts nor infer Feishu identity.
- Hardened notification contact tests so assertion failures redact destination values.

## v3.1.0

### Machine identity and Catalog registration

- Exposed verified machine principal type and authorized party claims, with fail-closed checks for
  unknown or contradictory identity fields.
- Replaced Catalog Basic credentials with an injected `core.TokenSource`; the SDK sends the current
  machine Access Token as Bearer and leaves acquisition, caching, and refresh to the caller.
- Preserved validated MFA authentication context across BFF callback and refresh, while keeping
  legacy user tokens without those claims compatible for their remaining lifetime.
- Existing `v3.0.0` Catalog callers must migrate from `ClientID`/`ClientSecret` to `Tokens` and run
  against IAM Core Service Account and service-scoped Catalog support.

## v3.0.0

### Business authorization contract v3

- Changed the module path to `github.com/swan-swan-swan/iam-core-sdk-go/v3`.
- Replaced encoded business domains with readable lower-kebab actions while preserving the reserved
  IAM lower-snake profile.
- Reduced `RouteSpec` and Manifest routes to Name、Method、RouteTemplate and Action; Resource Server
  and Canonical Resource are now deterministic derived values.
- Changed Catalog registration to Manifest v3 and direct dotted Route Name resources.
- Kept one Action reusable across multiple APIs and prohibited a second YAML route-to-action map.

## v2.0.0

### Unified authorization contract

- Added strict Action and logical Route Name validation through `runtime/authzcontract`.
- Made `RouteSpec` the single declaration used for route protection and Manifest v2 Catalog registration.
- Changed the module path to `github.com/swan-swan-swan/iam-core-sdk-go/v2` for the breaking contract.

## v1.0.0

### Stable API

- Promoted the single-Module Runtime、Management、Gin 和 Redis Adapter API to the first stable
  semantic-version release for IAM Core v1.9.0 consumers.
- Preserved the v0.10.0 browser global logout、front-channel receiver and absolute/idle Session
  policy contracts without changing public import paths.

## v0.10.0

### Browser global logout

- Added `bff.Client.GlobalLogoutHandler` for same-origin POST logout followed by a top-level redirect
  to IAM's trusted end-session endpoint; local session cleanup is idempotent even when no session exists.
- Added `bff.Client.FrontchannelLogoutHandler` with signed logout-token verification, Host-only Cookie
  cleanup, bounded IAM-origin messaging, and platform identifiers aligned with the IAM registration contract.
- Added configurable BFF session bounds with defaults of seven days absolute and twelve hours idle;
  authenticated activity slides only the idle deadline and never extends the absolute deadline.

## v0.9.2

### Application Handoff

- Accepted IAM Core's canonical `op_hnd_` identifier with a full 26-character ULID suffix instead
  of the shortened test-only fixture used by v0.9.1.

## v0.9.1

### Application Handoff

- Accepted IAM Core PDP `dec_` decision identifiers while keeping `op_cor_` correlation identifiers
  independently validated, so consumers can pass the authorization receipt without rewriting it.

## v0.8.0

### HTTP Resource Catalog

- Added `runtime/httpcatalog` for startup collection and complete-manifest registration of
  application-owned HTTP routes.
- Required action-aligned catalog coordinates: `ResourceServer` is the first Action segment and
  `Resource` joins the second and third segments with an underscore.
- Added fail-closed health state, deterministic route ordering, idempotent duplicate collection,
  dedicated `*-catalog-registrar` Basic credentials, bounded responses, and sanitized failures.
- Kept retry scheduling and lifecycle ownership in the consuming service; the SDK sends one request
  per `Sync` call and does not provision Applications, OIDC Clients, policies, roles, or users.

## v0.7.0

### OIDC security

- Contracted PKCE, OIDC Client security, roles management, and credential handling surfaces used by
  IAM Core v1.8.1 consumers.

## v0.6.0

### HTTP authorization

- Added an optional canonical three-level `RouteSpec.Action`. The SDK sends it as
  `expected_action` and rejects an allowed decision when IAM Core omits or returns a
  different derived Action.
- Preserved v0.5 request compatibility when Action is empty and preserved denied
  decision reason codes while exposing IAM Core's derived Action.
- Aligned the in-process PDP testkit with IAM Core's strict three-level Action format.

## v0.5.0

### Redis adapter

- Replaced Lua evaluation with Redis 6.2+ native commands and transactions, including Redis Cluster
  support. This is an operationally breaking change for deployments running Redis 6.0 or older;
  applications continue to supply their own go-redis Client, FailoverClient, or ClusterClient.

## v0.4.1

### Security

- Updated `github.com/go-jose/go-jose/v4` to v4.1.4 to address the published JWE denial-of-service advisory.
- Updated the Gin-transitive HTTP/3 dependencies `github.com/quic-go/quic-go` to v0.59.1 and `github.com/quic-go/qpack` to v0.6.0 to address published QPACK denial-of-service advisories.

## v0.4.0

### Single-module delivery

- Consolidated Runtime, Management, Gin Adapter, and Redis Adapter into a single root Module while
  keeping all public import paths unchanged.
- Removed the nested Gin and Redis `go.mod` files. Consumers install every SDK package through
  `github.com/swan-swan-swan/iam-core-sdk-go@v0.4.0`.
- Simplified release automation: every `dev` push is merged into `main`, then the root tag from
  `VERSION` is created and pushed with `main` atomically.
- Kept Docker, Moby, and Testcontainers isolated in the unpublished integration test Module.

## v0.3.0

### Breaking module layout

- Renamed the repository and root Module to `github.com/swan-swan-swan/iam-core-sdk-go`.
- Moved the existing public Runtime packages under `runtime/` and moved the independently versioned
  Gin and Redis modules under `runtime/adapters/`; no deprecated import wrapper is provided.

### Management

- Added the six approved Management domains: `applications`, `oidcclients`, `admission`,
  `groupmappings`, `catalog`, and `policies`, covering the frozen 42-endpoint IAM Core v1.8.1 contract.
- Added an injected `TokenSource`, strict single-request Bearer transport, envelope metadata, bounded
  response decoding, stable error kinds, and one terminal Observer event.
- Management operations read one token and send at most one HTTP request; the SDK 不自动重试 and
  does not refresh tokens or generate idempotency keys.
- Modeled the credential-creation-only Secret with redacting `SensitiveString`; callers must invoke
  `Reveal()` explicitly and later credential reads do not expose the Secret.
- Added explicit revision/hash conflict models without local policy compilation, automatic
  provisioning, cross-domain orchestration, or Runtime dependencies.

### Delivery and unsupported surfaces

- Added a safe Management example, the v0.2-to-v0.3 migration guide, compatibility matrix, and
  three-module atomic release gate.
- RPC, users, organizations, global roles, Cloud Provider, admission/authorization audits, and
  automatic provisioning remain unsupported.

## v0.2.0

### Breaking rewrite

- Removed the v0.1 root Client facade and the legacy `authn`, `authz`, `middleware`, `oidc`,
  root Session and in-tree framework/storage APIs.
- Removed no-PKCE, legacy roles profile, bare PDP decision and dual-credential compatibility behavior.
- Split public APIs into `core`, `bff`, `bff/session`, `httpauthz` and `testkit`; Gin and Redis are
  independently versioned adapter modules.

### IAM Core v1.8.1

- Added startup Discovery validation, RS256 JWKS/JWT verification, Client groups and actual granted
  scope modeling.
- Added server-side BFF login with mandatory PKCE S256, one-time state/nonce flows, strict return
  targets and explicit secure host-only cookies.
- Added finite configurable token, UserInfo and end-session operation timeouts, future-`iat`
  rejection, and response-lifetime capping for initial access tokens.
- Added atomic refresh rotation of TokenSet and identity data with fenced Session leases.
- Added distinct local and central logout handlers.

### HTTP authorization

- Added compiled Route Manifest and Binder validation at startup.
- Added strict v1.8.1 PDP envelope decoding and exactly one fail-closed PDP decision per protected
  request, with no PDP retry or post-401 credential refresh.
- Added sanitized low-cardinality Service outcome events and fail-closed conflict handling for
  Bearer plus malformed-but-present platform Session Cookies.
- Added thin `net/http` and optional Gin middleware entry points with defensive Context helpers.

### Storage, testing and release boundaries

- Added a separately installed Redis adapter that encrypts complete Flow/Session payloads and uses
  generation-bound, fenced, Redis server-time leases.
- Aligned Memory and Redis Session validation on initial version 1 and required idle expiry; Memory
  operations now preserve canceled and deadline contexts before mutation.
- Added a default-deny testkit and isolated Docker/Testcontainers Redis 6.2/7.4 conformance module.
- Kept Gin, go-redis, Docker, Moby and Testcontainers out of the root module dependency graph.
- Added v0.2 BFF, net/http, Gin and Redis examples plus release CI gates.

### Unsupported

- RPC and IAM management APIs are not included.
- Local PDP/RBAC fallback, authorization-result caching, plain/no PKCE and `roles` scope are not supported.

## v0.1.0

- Historical IAM Core v1.7.1-only SDK. See the migration guide before upgrading.
