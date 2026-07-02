const request = require("supertest");
const { createApp } = require("../../src/app");

async function registerAndLogin(app, email, password, role) {
  await request(app).post("/auth/register").send({ email, password, role }).expect(201);
  const login = await request(app).post("/auth/login").send({ email, password }).expect(200);
  return login.body.token;
}

jest.setTimeout(30000);

describe("api", () => {
  test("auth, permissions, crypto, alerts, metrics, benchmark, report, and audit endpoints work", async () => {
    const { app } = createApp();

    const operatorToken = await registerAndLogin(app, "operator@example.com", "OperatorPass!234", "crypto_operator");
    const auditorToken = await registerAndLogin(app, "auditor@example.com", "AuditorPass!234", "auditor");
    const viewerToken = await registerAndLogin(app, "viewer@example.com", "ViewerPass!234", "viewer");

    const missingToken = await request(app).post("/crypto/encrypt").send({ plaintext: "secret" }).expect(401);
    expect(missingToken.body.error.code).toBe("MISSING_TOKEN");

    const forbidden = await request(app)
      .post("/crypto/encrypt")
      .set("Authorization", `Bearer ${viewerToken}`)
      .send({ plaintext: "secret" })
      .expect(403);
    expect(forbidden.body.error.code).toBe("FORBIDDEN");

    const encrypted = await request(app)
      .post("/crypto/encrypt")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ plaintext: "secret" })
      .expect(200);
    expect(encrypted.body.data.ciphertext).toEqual(expect.any(String));

    const decrypted = await request(app)
      .post("/crypto/decrypt")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send(encrypted.body.data)
      .expect(200);
    expect(decrypted.body.data.plaintext).toBe("secret");

    const tampered = await request(app)
      .post("/crypto/decrypt")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ ...encrypted.body.data, ciphertext: `${encrypted.body.data.ciphertext.slice(0, -2)}ff` })
      .expect(400);
    expect(tampered.body.error.code).toBe("TAMPERED_CIPHERTEXT");

    const hmacSigned = await request(app)
      .post("/crypto/hmac/sign")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message" })
      .expect(200);
    expect(hmacSigned.body.data.signature).toEqual(expect.any(String));

    await request(app)
      .post("/crypto/hmac/verify")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message", signature: hmacSigned.body.data.signature, keyVersion: hmacSigned.body.data.keyVersion })
      .expect(200);

    await request(app)
      .post("/crypto/hmac/verify")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message modified", signature: hmacSigned.body.data.signature, keyVersion: hmacSigned.body.data.keyVersion })
      .expect(400);

    const rsaSigned = await request(app)
      .post("/crypto/rsa/sign")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message" })
      .expect(200);
    await request(app)
      .post("/crypto/rsa/verify")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message", signature: rsaSigned.body.data.signature, keyVersion: rsaSigned.body.data.keyVersion })
      .expect(200);
    await request(app)
      .post("/crypto/rsa/verify")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({ message: "message modified", signature: rsaSigned.body.data.signature, keyVersion: rsaSigned.body.data.keyVersion })
      .expect(400);

    const rotated = await request(app)
      .post("/crypto/rotate-key")
      .set("Authorization", `Bearer ${operatorToken}`)
      .send({})
      .expect(200);
    expect(rotated.body.data.version).toBe(2);

    const health = await request(app)
      .get("/crypto/key-health")
      .set("Authorization", `Bearer ${operatorToken}`)
      .expect(200);
    expect(health.body.data.status).toEqual(expect.any(String));

    const metrics = await request(app)
      .get("/crypto/metrics")
      .set("Authorization", `Bearer ${operatorToken}`)
      .expect(403);
    expect(metrics.body.error.code).toBe("FORBIDDEN");

    const metricsAllowed = await request(app)
      .get("/crypto/metrics")
      .set("Authorization", `Bearer ${auditorToken}`)
      .expect(403);
    expect(metricsAllowed.body.error.code).toBe("FORBIDDEN");

    const alerts = await request(app)
      .get("/crypto/alerts")
      .set("Authorization", `Bearer ${auditorToken}`)
      .expect(403);
    expect(alerts.body.error.code).toBe("FORBIDDEN");

    const publicSummary = await request(app).get("/public/summary").expect(200);
    expect(publicSummary.body.summary.keyHealth).toBeDefined();

    const audit = await request(app)
      .get("/audit")
      .set("Authorization", `Bearer ${auditorToken}`)
      .expect(200);
    expect(audit.body.data.count).toBeGreaterThan(0);
    expect(Array.isArray(audit.body.data.events)).toBe(true);
  });

  test("security engineer can view metrics, alerts, benchmark, and report", async () => {
    const { app } = createApp();
    const token = await registerAndLogin(app, "engineer@example.com", "EngineerPass!234", "security_engineer");

    await request(app)
      .post("/crypto/encrypt")
      .set("Authorization", `Bearer ${token}`)
      .send({ plaintext: "secret" })
      .expect(403);

    const metrics = await request(app)
      .get("/crypto/metrics")
      .set("Authorization", `Bearer ${token}`)
      .expect(200);
    expect(metrics.body.data.totalCryptoEvents).toBeGreaterThanOrEqual(0);

    const alerts = await request(app)
      .get("/crypto/alerts")
      .set("Authorization", `Bearer ${token}`)
      .expect(200);
    expect(Array.isArray(alerts.body.data)).toBe(true);

    const benchmark = await request(app)
      .post("/crypto/benchmark")
      .set("Authorization", `Bearer ${token}`)
      .send({})
      .expect(200);
    expect(benchmark.body.data.fastestOperation).toEqual(expect.any(String));

    const report = await request(app)
      .get("/crypto/report")
      .set("Authorization", `Bearer ${token}`)
      .expect(200);
    expect(report.body.data.riskLevel).toEqual(expect.any(String));
  });
});
