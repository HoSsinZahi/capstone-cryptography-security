const { createSystem } = require("../../src/system");
const { AppError } = require("../../src/utils/errors");

jest.setTimeout(30000);

describe("crypto service", () => {
  test("aes encrypt/decrypt works and tampering is rejected", () => {
    const { cryptoService } = createSystem();
    const encrypted = cryptoService.encrypt({ plaintext: "secret" });
    const decrypted = cryptoService.decrypt(encrypted);

    expect(decrypted.plaintext).toBe("secret");

    expect(() =>
      cryptoService.decrypt({
        ...encrypted,
        ciphertext: `${encrypted.ciphertext.slice(0, -2)}ff`
      })
    ).toThrow(AppError);
  });

  test("hmac and rsa sign/verify work", () => {
    const { cryptoService } = createSystem();
    const hmac = cryptoService.hmacSign({ message: "hello" });
    expect(cryptoService.hmacVerify({ message: "hello", signature: hmac.signature, keyVersion: hmac.keyVersion }).verified).toBe(true);
    expect(() => cryptoService.hmacVerify({ message: "hello!", signature: hmac.signature, keyVersion: hmac.keyVersion })).toThrow(AppError);

    const rsa = cryptoService.rsaSign({ message: "hello" });
    expect(cryptoService.rsaVerify({ message: "hello", signature: rsa.signature, keyVersion: rsa.keyVersion }).verified).toBe(true);
    expect(() => cryptoService.rsaVerify({ message: "hello!", signature: rsa.signature, keyVersion: rsa.keyVersion })).toThrow(AppError);
  });

  test("key rotation, health, metrics, alerts, benchmark, and report work", () => {
    const { cryptoService, auditService } = createSystem();
    const initialAlerts = cryptoService.buildAlerts();
    expect(initialAlerts.length).toBeGreaterThan(0);
    const rotated = cryptoService.rotateKey();
    expect(rotated.version).toBe(2);

    cryptoService.encrypt({ plaintext: "abc" });
    cryptoService.hmacSign({ message: "abc" });
    const metrics = cryptoService.calculateMetrics();
    expect(metrics.totalCryptoEvents).toBeGreaterThan(0);
    expect(metrics.encryptionCount).toBeGreaterThan(0);
    expect(metrics.hmacSignCount).toBeGreaterThan(0);

    const alerts = cryptoService.buildAlerts();
    expect(alerts.length).toBeGreaterThanOrEqual(0);

    const benchmark = cryptoService.benchmark();
    auditService.log(auditService.events.BENCHMARK_EXECUTED, { fastestOperation: benchmark.fastestOperation });
    expect(benchmark.fastestOperation).toEqual(expect.any(String));
    expect(benchmark.slowestOperation).toEqual(expect.any(String));

    const health = cryptoService.keyHealth();
    expect(health.status).toEqual(expect.any(String));

    const report = cryptoService.generateReport();
    expect(report.projectName).toMatch(/Capstone Cryptography/);
    expect(report.metrics.totalCryptoEvents).toBeGreaterThan(0);
    expect(report.riskLevel).toEqual(expect.any(String));
    expect(report.auditEventsCount).toBeGreaterThan(0);
  });
});
