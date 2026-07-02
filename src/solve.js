const { createSystem } = require("./system");

function solve() {
  const system = createSystem();
  const { authService, cryptoService, auditService } = system;

  const admin = authService.register({
    email: "admin@example.com",
    password: "AdminPass!234",
    role: "admin"
  });
  const operator = authService.register({
    email: "operator@example.com",
    password: "OperatorPass!234",
    role: "crypto_operator"
  });
  const auditor = authService.register({
    email: "auditor@example.com",
    password: "AuditorPass!234",
    role: "auditor"
  });

  const login = authService.login({
    email: operator.email,
    password: "OperatorPass!234"
  });
  const verifiedToken = authService.verifyToken(login.token);

  const plaintext = "Sensitive capstone payload";
  const encrypted = cryptoService.encrypt({ plaintext });
  const decrypted = cryptoService.decrypt(encrypted);

  const hmacSigned = cryptoService.hmacSign({ message: plaintext });
  const hmacVerified = cryptoService.hmacVerify({
    message: plaintext,
    signature: hmacSigned.signature,
    keyVersion: hmacSigned.keyVersion
  });

  const rsaSigned = cryptoService.rsaSign({ message: plaintext });
  const rsaVerified = cryptoService.rsaVerify({
    message: plaintext,
    signature: rsaSigned.signature,
    keyVersion: rsaSigned.keyVersion
  });

  cryptoService.buildAlerts();
  const rotatedKey = cryptoService.rotateKey();

  try {
    cryptoService.decrypt({
      ...encrypted,
      ciphertext: `${encrypted.ciphertext.slice(0, -2)}ff`
    });
  } catch (error) {
    // Expected tamper detection for the capstone workflow.
  }

  try {
    cryptoService.hmacVerify({
      message: `${plaintext} modified`,
      signature: hmacSigned.signature,
      keyVersion: hmacSigned.keyVersion
    });
  } catch (error) {
    // Expected tamper detection for the capstone workflow.
  }

  try {
    cryptoService.rsaVerify({
      message: `${plaintext} modified`,
      signature: rsaSigned.signature,
      keyVersion: rsaSigned.keyVersion
    });
  } catch (error) {
    // Expected tamper detection for the capstone workflow.
  }

  const benchmark = cryptoService.benchmark();
  auditService.log(auditService.events.BENCHMARK_EXECUTED, {
    operations: benchmark.operations.length,
    fastestOperation: benchmark.fastestOperation
  });

  const metrics = cryptoService.calculateMetrics();
  const alerts = cryptoService.buildAlerts();
  const keyHealth = cryptoService.keyHealth();
  const report = cryptoService.generateReport();
  const risk = cryptoService.calculateRiskScore();

  return {
    success: true,
    userCount: system.store.users.length,
    verifiedJwt: Boolean(verifiedToken && verifiedToken.user),
    encrypted,
    decrypted,
    hmacVerified,
    rsaVerified,
    rotatedKeyVersion: rotatedKey.version,
    alertsCount: alerts.length,
    riskLevel: risk.level,
    keyHealth,
    benchmarkSummary: {
      fastestOperation: benchmark.fastestOperation,
      slowestOperation: benchmark.slowestOperation,
      durationMs: benchmark.durationMs
    },
    reportSummary: {
      projectName: report.projectName,
      riskLevel: report.riskLevel,
      alertsCount: report.alerts.length,
      auditEventsCount: report.auditEventsCount
    },
    metrics,
    auditEventsCount: auditService.count(),
    admin,
    operator,
    auditor
  };
}

if (require.main === module) {
  // eslint-disable-next-line no-console
  console.log(JSON.stringify(solve(), null, 2));
}

module.exports = solve;
