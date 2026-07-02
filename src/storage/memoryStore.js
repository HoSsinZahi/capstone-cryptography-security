const crypto = require("crypto");
const { generateSymmetricMaterial, deriveFingerprint } = require("../utils/cryptoHelpers");

function createKeyMaterial(version, createdAt) {
  const material = generateSymmetricMaterial();
  const rsa = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });

  return {
    version,
    createdAt,
    rotatedAt: createdAt,
    aesKey: material.aesKey,
    hmacKey: material.hmacKey,
    rsaPublicKey: rsa.publicKey,
    rsaPrivateKey: rsa.privateKey,
    fingerprint: deriveFingerprint(Buffer.concat([material.aesKey, material.hmacKey, Buffer.from(rsa.publicKey)]))
  };
}

function createMemoryStore() {
  const initialCreatedAt = new Date(Date.now() - 1000 * 60 * 60 * 48).toISOString();
  const firstKey = createKeyMaterial(1, initialCreatedAt);

  return {
    users: [],
    authSessions: [],
    keyVersions: [firstKey],
    activeKeyVersion: 1,
    cryptoEvents: [],
    auditEvents: [],
    alerts: [],
    lastBenchmark: null,
    reports: [],
    counters: {
      userId: 1,
      keyVersion: 1
    }
  };
}

module.exports = {
  createMemoryStore,
  createKeyMaterial
};
