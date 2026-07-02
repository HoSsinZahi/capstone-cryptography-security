const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { AppError } = require("../utils/errors");
const { ALERT_THRESHOLDS, ALERT_TYPES, EVENT_TYPES, SEVERITIES } = require("../config/constants");
const { createKeyMaterial } = require("../storage/memoryStore");

function createCryptoService({ store, auditService }) {
  const jwtSecret = crypto.randomBytes(32).toString("hex");

  function getActiveKey() {
    return store.keyVersions.find((item) => item.version === store.activeKeyVersion);
  }

  function getKeyByVersion(version) {
    return store.keyVersions.find((item) => item.version === Number(version));
  }

  function recordEvent(type, severity, details) {
    const event = {
      id: `${type}_${store.cryptoEvents.length + 1}`,
      type,
      severity: severity || SEVERITIES.INFO,
      details: details || {},
      createdAt: new Date().toISOString()
    };

    store.cryptoEvents.push(event);
    return event;
  }

  function recordAlert(type, severity, details) {
    const existing = store.alerts.find((item) => item.type === type);
    if (existing) {
      existing.severity = severity || existing.severity;
      existing.details = { ...(existing.details || {}), ...(details || {}) };
      existing.updatedAt = new Date().toISOString();
      return existing;
    }

    const alert = {
      id: `${type}_${store.alerts.length + 1}`,
      type,
      severity: severity || SEVERITIES.WARNING,
      details: details || {},
      createdAt: new Date().toISOString()
    };

    store.alerts.push(alert);
    return alert;
  }

  function encrypt({ plaintext }) {
    if (typeof plaintext !== "string" || plaintext.length === 0) {
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "encrypt" });
      throw new AppError(400, "Plaintext is required.", "PLAINTEXT_REQUIRED");
    }

    const key = getActiveKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key.aesKey, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    const encrypted = {
      keyVersion: key.version,
      iv: iv.toString("hex"),
      ciphertext: ciphertext.toString("hex"),
      authTag: tag.toString("hex")
    };

    recordEvent(EVENT_TYPES.ENCRYPTION_PERFORMED, SEVERITIES.INFO, { keyVersion: key.version });
    auditService.log(auditService.events.ENCRYPTION_PERFORMED, { keyVersion: key.version });
    return encrypted;
  }

  function decrypt({ keyVersion, iv, ciphertext, authTag }) {
    try {
      const key = getKeyByVersion(keyVersion);
      if (!key) {
        throw new AppError(400, "Unknown key version.", "UNKNOWN_KEY_VERSION");
      }

      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        key.aesKey,
        Buffer.from(iv, "hex")
      );
      decipher.setAuthTag(Buffer.from(authTag, "hex"));
      const decrypted = Buffer.concat([
        decipher.update(Buffer.from(ciphertext, "hex")),
        decipher.final()
      ]).toString("utf8");

      recordEvent(EVENT_TYPES.DECRYPTION_PERFORMED, SEVERITIES.INFO, { keyVersion: key.version });
      auditService.log(auditService.events.DECRYPTION_PERFORMED, { keyVersion: key.version });
      return { plaintext: decrypted, keyVersion: key.version };
    } catch (error) {
      recordEvent(EVENT_TYPES.TAMPER_DETECTED, SEVERITIES.CRITICAL, { operation: "decrypt" });
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "decrypt", reason: error.message });
      recordAlert(ALERT_TYPES.TAMPER_THRESHOLD, SEVERITIES.CRITICAL, { reason: "Ciphertext integrity check failed." });
      throw new AppError(400, "Tampered or invalid ciphertext detected.", "TAMPERED_CIPHERTEXT");
    }
  }

  function hmacSign({ message }) {
    if (typeof message !== "string" || !message.length) {
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "hmacSign" });
      throw new AppError(400, "Message is required.", "MESSAGE_REQUIRED");
    }

    const key = getActiveKey();
    const signature = crypto.createHmac("sha256", key.hmacKey).update(message, "utf8").digest("hex");
    recordEvent(EVENT_TYPES.HMAC_SIGNED, SEVERITIES.INFO, { keyVersion: key.version });
    auditService.log(auditService.events.SIGNATURE_CREATED, { type: "hmac", keyVersion: key.version });
    return { signature, keyVersion: key.version };
  }

  function hmacVerify({ message, signature, keyVersion }) {
    try {
      const key = getKeyByVersion(keyVersion) || getActiveKey();
      const expected = crypto.createHmac("sha256", key.hmacKey).update(message, "utf8").digest("hex");
      const provided = Buffer.from(signature, "hex");
      const expectedBuffer = Buffer.from(expected, "hex");
      const verified =
        provided.length === expectedBuffer.length &&
        crypto.timingSafeEqual(provided, expectedBuffer);

      if (!verified) {
        throw new Error("HMAC verification failed.");
      }

      recordEvent(EVENT_TYPES.HMAC_VERIFIED, SEVERITIES.INFO, { keyVersion: key.version });
      auditService.log(auditService.events.SIGNATURE_VERIFIED, { type: "hmac", keyVersion: key.version });
      return { verified: true, keyVersion: key.version };
    } catch (error) {
      recordEvent(EVENT_TYPES.TAMPER_DETECTED, SEVERITIES.CRITICAL, { operation: "hmacVerify" });
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "hmacVerify", reason: error.message });
      throw new AppError(400, "HMAC verification failed.", "HMAC_VERIFY_FAILED");
    }
  }

  function rsaSign({ message }) {
    if (typeof message !== "string" || !message.length) {
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "rsaSign" });
      throw new AppError(400, "Message is required.", "MESSAGE_REQUIRED");
    }

    const key = getActiveKey();
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(message, "utf8");
    signer.end();
    const signature = signer.sign(key.rsaPrivateKey, "hex");
    recordEvent(EVENT_TYPES.RSA_SIGNED, SEVERITIES.INFO, { keyVersion: key.version });
    auditService.log(auditService.events.SIGNATURE_CREATED, { type: "rsa", keyVersion: key.version });
    return { signature, keyVersion: key.version };
  }

  function rsaVerify({ message, signature, keyVersion }) {
    try {
      const key = getKeyByVersion(keyVersion) || getActiveKey();
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(message, "utf8");
      verifier.end();
      const verified = verifier.verify(key.rsaPublicKey, signature, "hex");
      if (!verified) {
        throw new Error("RSA verification failed.");
      }

      recordEvent(EVENT_TYPES.RSA_VERIFIED, SEVERITIES.INFO, { keyVersion: key.version });
      auditService.log(auditService.events.SIGNATURE_VERIFIED, { type: "rsa", keyVersion: key.version });
      return { verified: true, keyVersion: key.version };
    } catch (error) {
      recordEvent(EVENT_TYPES.TAMPER_DETECTED, SEVERITIES.CRITICAL, { operation: "rsaVerify" });
      recordEvent(EVENT_TYPES.CRYPTO_ERROR, SEVERITIES.CRITICAL, { operation: "rsaVerify", reason: error.message });
      throw new AppError(400, "RSA verification failed.", "RSA_VERIFY_FAILED");
    }
  }

  function rotateKey() {
    const newVersion = store.counters.keyVersion + 1;
    store.counters.keyVersion = newVersion;
    const createdAt = new Date().toISOString();
    const keyMaterial = createKeyMaterial(newVersion, createdAt);
    store.keyVersions.push(keyMaterial);
    store.activeKeyVersion = newVersion;
    recordEvent(EVENT_TYPES.KEY_ROTATED, SEVERITIES.INFO, { version: newVersion });
    auditService.log(auditService.events.KEY_ROTATED, { version: newVersion });
    return keyMaterial;
  }

  function keyHealth() {
    const activeKey = getActiveKey();
    const ageMs = Date.now() - new Date(activeKey.createdAt).getTime();
    const hasRotation = store.keyVersions.length > 1;
    let status = "healthy";

    if (!hasRotation) {
      status = "critical";
    } else if (ageMs >= ALERT_THRESHOLDS.staleKeyAgeMs) {
      status = "warning";
    }

    return {
      status,
      activeVersion: activeKey.version,
      keyCount: store.keyVersions.length,
      ageMs,
      stale: ageMs >= ALERT_THRESHOLDS.staleKeyAgeMs,
      hasRotation,
      lastRotatedAt: activeKey.rotatedAt
    };
  }

  function calculateMetrics() {
    const events = store.cryptoEvents;
    const countByType = (type) => events.filter((event) => event.type === type).length;

    const eventsByType = events.reduce((acc, event) => {
      acc[event.type] = (acc[event.type] || 0) + 1;
      return acc;
    }, {});

    const eventsBySeverity = events.reduce((acc, event) => {
      acc[event.severity] = (acc[event.severity] || 0) + 1;
      return acc;
    }, {});

    return {
      totalCryptoEvents: events.length,
      encryptionCount: countByType(EVENT_TYPES.ENCRYPTION_PERFORMED),
      decryptionCount: countByType(EVENT_TYPES.DECRYPTION_PERFORMED),
      hmacSignCount: countByType(EVENT_TYPES.HMAC_SIGNED),
      hmacVerifyCount: countByType(EVENT_TYPES.HMAC_VERIFIED),
      rsaSignCount: countByType(EVENT_TYPES.RSA_SIGNED),
      rsaVerifyCount: countByType(EVENT_TYPES.RSA_VERIFIED),
      keyRotationCount: countByType(EVENT_TYPES.KEY_ROTATED),
      tamperDetectedCount: countByType(EVENT_TYPES.TAMPER_DETECTED),
      cryptoErrorCount: countByType(EVENT_TYPES.CRYPTO_ERROR),
      eventsByType,
      eventsBySeverity
    };
  }

  function buildAlerts() {
    const alerts = [];
    const health = keyHealth();
    if (health.stale) {
      alerts.push(recordAlert(ALERT_TYPES.STALE_KEY, SEVERITIES.WARNING, { activeVersion: health.activeVersion, ageMs: health.ageMs }));
    }
    if (store.keyVersions.length <= 1) {
      alerts.push(recordAlert(ALERT_TYPES.NO_KEY_ROTATION, SEVERITIES.CRITICAL, { activeVersion: health.activeVersion }));
    }

    const metrics = calculateMetrics();
    if (metrics.tamperDetectedCount >= ALERT_THRESHOLDS.tamper) {
      alerts.push(recordAlert(ALERT_TYPES.TAMPER_THRESHOLD, SEVERITIES.CRITICAL, { count: metrics.tamperDetectedCount }));
    }
    if (metrics.cryptoErrorCount >= ALERT_THRESHOLDS.cryptoErrors) {
      alerts.push(recordAlert(ALERT_TYPES.CRYPTO_ERROR_THRESHOLD, SEVERITIES.CRITICAL, { count: metrics.cryptoErrorCount }));
    }
    if (store.cryptoEvents.some((event) => event.severity === SEVERITIES.CRITICAL)) {
      alerts.push(recordAlert(ALERT_TYPES.CRITICAL_EVENT, SEVERITIES.CRITICAL, { criticalEvents: store.cryptoEvents.filter((event) => event.severity === SEVERITIES.CRITICAL).length }));
    }

    return alerts;
  }

  function benchmark() {
    const sampleMessage = "benchmark message payload";
    const samplePlaintext = "benchmark plaintext payload";
    const aesRuns = 200;
    const hmacRuns = 500;
    const rsaRuns = 50;
    const jwtRuns = 500;

    const operations = [];
    const measure = (name, fn, iterations) => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < iterations; i += 1) {
        fn();
      }
      const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
      operations.push({
        name,
        durationMs: Number(durationMs.toFixed(3)),
        operationsPerSecond: Number(((iterations / durationMs) * 1000).toFixed(2))
      });
    };

    const key = getActiveKey();
    measure("aes-encrypt", () => {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", key.aesKey, iv);
      cipher.update(samplePlaintext, "utf8");
      cipher.final();
      cipher.getAuthTag();
    }, aesRuns);

    const encrypted = encrypt({ plaintext: samplePlaintext });
    measure("aes-decrypt", () => {
      const decipher = crypto.createDecipheriv("aes-256-gcm", key.aesKey, Buffer.from(encrypted.iv, "hex"));
      decipher.setAuthTag(Buffer.from(encrypted.authTag, "hex"));
      decipher.update(Buffer.from(encrypted.ciphertext, "hex"));
      decipher.final();
    }, aesRuns);

    measure("hmac-sign", () => {
      crypto.createHmac("sha256", key.hmacKey).update(sampleMessage, "utf8").digest("hex");
    }, hmacRuns);

    const signedHmac = crypto.createHmac("sha256", key.hmacKey).update(sampleMessage, "utf8").digest("hex");
    measure("hmac-verify", () => {
      const expected = crypto.createHmac("sha256", key.hmacKey).update(sampleMessage, "utf8").digest("hex");
      crypto.timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(signedHmac, "hex"));
    }, hmacRuns);

    measure("rsa-sign", () => {
      const signer = crypto.createSign("RSA-SHA256");
      signer.update(sampleMessage, "utf8");
      signer.end();
      signer.sign(key.rsaPrivateKey, "hex");
    }, rsaRuns);

    const rsaSignature = rsaSign({ message: sampleMessage }).signature;
    measure("rsa-verify", () => {
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(sampleMessage, "utf8");
      verifier.end();
      verifier.verify(key.rsaPublicKey, rsaSignature, "hex");
    }, rsaRuns);

    measure("jwt-generate", () => {
      jwt.sign({ sub: 1, role: "benchmark" }, jwtSecret, {
        algorithm: "HS256",
        issuer: "capstone-cryptography-security",
        audience: "capstone-api",
        expiresIn: "5m"
      });
    }, jwtRuns);

    const token = jwt.sign({ sub: 1, role: "benchmark" }, jwtSecret, {
      algorithm: "HS256",
      issuer: "capstone-cryptography-security",
      audience: "capstone-api",
      expiresIn: "5m"
    });
    measure("jwt-verify", () => {
      jwt.verify(token, jwtSecret, {
        algorithms: ["HS256"],
        issuer: "capstone-cryptography-security",
        audience: "capstone-api"
      });
    }, jwtRuns);

    const durationMs = Number(operations.reduce((sum, item) => sum + item.durationMs, 0).toFixed(3));
    const fastest = operations.reduce((best, item) => (item.operationsPerSecond > best.operationsPerSecond ? item : best), operations[0]);
    const slowest = operations.reduce((worst, item) => (item.operationsPerSecond < worst.operationsPerSecond ? item : worst), operations[0]);

    const benchmarkResult = {
      durationMs,
      operations,
      fastestOperation: fastest.name,
      slowestOperation: slowest.name,
      optimizationRecommendations: [
        "Reuse warmed key material and keep RSA usage limited to workflows that truly require asymmetric signatures.",
        "Prefer AES-GCM and HMAC for bulk data paths because they consistently outperform RSA in throughput benchmarks.",
        "Cache verified JWT claims for short-lived requests to reduce repeated verification overhead."
      ]
    };
    store.lastBenchmark = benchmarkResult;
    return benchmarkResult;
  }

  function calculateRiskScore() {
    const metrics = calculateMetrics();
    const health = keyHealth();
    const failedVerifications = metrics.tamperDetectedCount;
    const missingRotations = health.hasRotation ? 0 : 25;
    const stalePenalty = health.stale ? 20 : 0;
    const tamperPenalty = metrics.tamperDetectedCount * 15;
    const errorPenalty = metrics.cryptoErrorCount * 12;
    const verificationPenalty = failedVerifications * 10;

    const score = Math.min(100, stalePenalty + tamperPenalty + errorPenalty + verificationPenalty + missingRotations);
    let level = "low";
    if (score >= 80) {
      level = "critical";
    } else if (score >= 55) {
      level = "high";
    } else if (score >= 25) {
      level = "medium";
    }

    return { score, level };
  }

  function generateReport() {
    const metrics = calculateMetrics();
    const alerts = store.alerts.slice();
    const health = keyHealth();
    const risk = calculateRiskScore();
    const recommendations = [];

    if (health.stale) {
      recommendations.push("Rotate the active key immediately and enforce a stricter rotation cadence.");
    }
    if (metrics.tamperDetectedCount > 0) {
      recommendations.push("Review tamper events and verify every failing payload path is observable.");
    }
    if (metrics.cryptoErrorCount > 0) {
      recommendations.push("Improve input validation and failure telemetry for cryptographic endpoints.");
    }
    if (!recommendations.length) {
      recommendations.push("Maintain the current rotation cadence and continue monitoring crypto event volume.");
    }

    const report = {
      projectName: "Capstone Cryptography for Security - Day 30 Engineer",
      keyHealth: health,
      metrics,
      alerts,
      benchmarks: store.lastBenchmark,
      riskScore: risk.score,
      riskLevel: risk.level,
      auditEventsCount: auditService.count(),
      recommendations,
      productionReadinessNotes: [
        "Authentication uses bcryptjs password hashing and JWTs with issuer and audience validation.",
        "Encryption relies on AES-256-GCM with per-request IVs and authenticated tags.",
        "Key rotation retains versioned historical material entirely in memory for deterministic testing.",
        "Monitoring captures crypto events, audit activity, and alert conditions in a centralized store.",
        "All routes are protected with layered middleware and centralized error handling."
      ],
      generatedAt: new Date().toISOString()
    };

    store.reports.push(report);
    auditService.log(auditService.events.REPORT_GENERATED, { riskLevel: report.riskLevel, riskScore: report.riskScore });
    return report;
  }

  return {
    jwtSecret,
    getActiveKey,
    getKeyByVersion,
    recordEvent,
    recordAlert,
    encrypt,
    decrypt,
    hmacSign,
    hmacVerify,
    rsaSign,
    rsaVerify,
    rotateKey,
    keyHealth,
    calculateMetrics,
    buildAlerts,
    benchmark,
    calculateRiskScore,
    generateReport
  };
}

module.exports = {
  createCryptoService
};
