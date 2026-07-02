const ROLES = {
  ADMIN: "admin",
  SECURITY_ENGINEER: "security_engineer",
  CRYPTO_OPERATOR: "crypto_operator",
  AUDITOR: "auditor",
  VIEWER: "viewer"
};

const EVENT_TYPES = {
  ENCRYPTION_PERFORMED: "encryption_performed",
  DECRYPTION_PERFORMED: "decryption_performed",
  HMAC_SIGNED: "hmac_signed",
  HMAC_VERIFIED: "hmac_verified",
  RSA_SIGNED: "rsa_signed",
  RSA_VERIFIED: "rsa_verified",
  JWT_VERIFIED: "jwt_verified",
  KEY_ROTATED: "key_rotated",
  TAMPER_DETECTED: "tamper_detected",
  CRYPTO_ERROR: "crypto_error"
};

const AUDIT_EVENTS = {
  USER_REGISTERED: "user_registered",
  LOGIN_SUCCESS: "login_success",
  LOGIN_FAILED: "login_failed",
  ACCESS_DENIED: "access_denied",
  ENCRYPTION_PERFORMED: "encryption_performed",
  DECRYPTION_PERFORMED: "decryption_performed",
  SIGNATURE_CREATED: "signature_created",
  SIGNATURE_VERIFIED: "signature_verified",
  KEY_ROTATED: "key_rotated",
  BENCHMARK_EXECUTED: "benchmark_executed",
  REPORT_GENERATED: "report_generated"
};

const ALERT_TYPES = {
  STALE_KEY: "stale_key_detected",
  TAMPER_THRESHOLD: "tamper_threshold_exceeded",
  CRYPTO_ERROR_THRESHOLD: "crypto_error_threshold_exceeded",
  NO_KEY_ROTATION: "no_key_rotation_exists",
  CRITICAL_EVENT: "critical_crypto_event"
};

const SEVERITIES = {
  INFO: "info",
  WARNING: "warning",
  CRITICAL: "critical"
};

const ALERT_THRESHOLDS = {
  tamper: 1,
  cryptoErrors: 1,
  staleKeyAgeMs: 1000 * 60 * 60 * 24
};

const PASSWORD_POLICY = {
  minLength: 12,
  upper: /[A-Z]/,
  lower: /[a-z]/,
  digit: /\d/,
  special: /[^A-Za-z0-9]/
};

const JWT = {
  issuer: "capstone-cryptography-security",
  audience: "capstone-api",
  expiresIn: "2h"
};

module.exports = {
  ROLES,
  EVENT_TYPES,
  AUDIT_EVENTS,
  ALERT_TYPES,
  SEVERITIES,
  ALERT_THRESHOLDS,
  PASSWORD_POLICY,
  JWT
};
