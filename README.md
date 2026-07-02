# Capstone Cryptography for Security - Day 30 Engineer

Production-style CommonJS Node.js capstone that combines secure authentication, authorization, encryption, signing, key management, monitoring, benchmarking, audit logging, alerts, reports, and a final solve workflow.

## Setup

```bash
npm install
npm test
npm start
```

Optional demo run:

```bash
npm run demo
```

## Stack

- Node.js with CommonJS
- Express API
- Jest and Supertest
- bcryptjs
- jsonwebtoken
- helmet
- express-rate-limit
- Node.js built-in `crypto`
- In-memory storage only

## Architecture

The project uses a layered structure:

- `src/app.js` composes middleware and routes.
- `src/system.js` builds the in-memory store and services.
- `src/services/` contains auth, crypto, and audit logic.
- `src/routes/` exposes HTTP endpoints.
- `src/middleware/` handles auth and centralized errors.
- `src/storage/` keeps all runtime state in memory.
- `src/solve.js` runs the full capstone workflow.

This keeps the API thin and pushes security logic into testable services.

## Authentication

Endpoints:

- `POST /auth/register`
- `POST /auth/login`

Features:

- bcrypt password hashing
- duplicate email rejection
- strong password policy
- JWT generation and verification

## Authorization

Roles:

- `admin`
- `security_engineer`
- `crypto_operator`
- `auditor`
- `viewer`

Highlights:

- `admin` can access everything
- `security_engineer` can view reports, metrics, and alerts
- `crypto_operator` can encrypt, decrypt, sign, verify, and rotate keys
- `auditor` can view audit logs and reports
- `viewer` can only view public summary

## Cryptography Design

Implemented crypto controls:

- AES-256-GCM encryption and decryption
- HMAC-SHA256 signing and verification
- RSA-2048 key pair generation
- RSA signing and verification
- secure random key generation
- secure IV generation
- tamper detection for ciphertext and signatures

AES-GCM is used for confidentiality and integrity on payload data. HMAC provides fast integrity checks. RSA is used for asymmetric signing and verification. JWTs are signed with a separate server secret and validated with issuer and audience checks.

## Key Management

Capabilities:

- active symmetric key
- key version metadata
- key rotation
- retrieve key by version
- key health status: `healthy`, `warning`, `critical`
- stale key detection

Key versions are stored in memory with timestamps and material fingerprints so the service can report health and history deterministically during tests.

## Monitoring and Audit

Crypto events tracked:

- `encryption_performed`
- `decryption_performed`
- `hmac_signed`
- `hmac_verified`
- `rsa_signed`
- `rsa_verified`
- `jwt_verified`
- `key_rotated`
- `tamper_detected`
- `crypto_error`

Audit events tracked:

- `user_registered`
- `login_success`
- `login_failed`
- `access_denied`
- `encryption_performed`
- `decryption_performed`
- `signature_created`
- `signature_verified`
- `key_rotated`
- `benchmark_executed`
- `report_generated`

## Metrics

The metrics endpoint calculates:

- `totalCryptoEvents`
- `encryptionCount`
- `decryptionCount`
- `hmacSignCount`
- `hmacVerifyCount`
- `rsaSignCount`
- `rsaVerifyCount`
- `keyRotationCount`
- `tamperDetectedCount`
- `cryptoErrorCount`
- `eventsByType`
- `eventsBySeverity`

## Alerts

Alerts are generated for:

- stale key detected
- tamper events exceeding threshold
- crypto errors exceeding threshold
- no key rotation exists
- critical crypto event appears

## Benchmarking

The benchmark suite measures:

- AES encryption
- AES decryption
- HMAC signing
- HMAC verification
- RSA signing
- RSA verification
- JWT generation
- JWT verification

Each benchmark returns:

- `durationMs`
- `operationsPerSecond`
- `fastestOperation`
- `slowestOperation`
- `optimizationRecommendations`

## Risk Scoring

Risk is calculated from:

- stale keys
- tamper events
- crypto errors
- missing rotations
- failed verifications

Risk levels:

- `low`
- `medium`
- `high`
- `critical`

## Reports

`GET /crypto/report` returns a final JSON report with:

- `projectName`
- `keyHealth`
- `metrics`
- `alerts`
- `benchmarks`
- `riskScore`
- `riskLevel`
- `auditEventsCount`
- `recommendations`
- `productionReadinessNotes`
- `generatedAt`

## API Usage

Public:

- `GET /health`
- `GET /public/summary`

Auth:

- `POST /auth/register`
- `POST /auth/login`

Crypto:

- `POST /crypto/encrypt`
- `POST /crypto/decrypt`
- `POST /crypto/hmac/sign`
- `POST /crypto/hmac/verify`
- `POST /crypto/rsa/sign`
- `POST /crypto/rsa/verify`
- `POST /crypto/rotate-key`
- `GET /crypto/key-health`
- `GET /crypto/metrics`
- `GET /crypto/alerts`
- `POST /crypto/benchmark`
- `GET /crypto/report`

Audit:

- `GET /audit`

Example login flow:

```bash
curl -X POST http://localhost:3000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@example.com","password":"OperatorPass!234","role":"crypto_operator"}'
```

```bash
curl -X POST http://localhost:3000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@example.com","password":"OperatorPass!234"}'
```

Use the returned token as:

```bash
Authorization: Bearer <token>
```

## Tests

Coverage includes:

- registration hashes password
- duplicate email rejected
- weak password rejected
- login returns JWT
- invalid login rejected
- missing token returns 401
- forbidden role returns 403
- AES encrypt/decrypt works
- tampered ciphertext rejected
- HMAC sign/verify works
- modified HMAC message rejected
- RSA sign/verify works
- modified RSA message rejected
- key rotation works
- key health calculated
- crypto events logged
- alerts generated
- metrics calculated
- benchmark generated
- report generated
- solve workflow passes

Run:

```bash
npm test
```

## Production Considerations

This capstone is intentionally in-memory for testing, but real production hardening would include:

- persistent encrypted key storage or KMS integration
- per-role audit retention policies
- centralized logs and alert forwarding
- stronger secrets management
- replay protection and token revocation
- background key rotation jobs
- metrics export to observability tooling
- stricter request validation and schema enforcement

## Solve Workflow

`src/solve.js` demonstrates the whole platform:

- registers admin, crypto operator, and auditor
- logs in the crypto operator
- verifies JWT
- encrypts and decrypts sensitive data
- signs and verifies HMAC
- signs and verifies RSA
- rotates the key
- simulates tamper detection
- generates metrics, alerts, benchmark, key health, and final report

