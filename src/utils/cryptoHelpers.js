const crypto = require("crypto");

function generateSymmetricMaterial() {
  return {
    aesKey: crypto.randomBytes(32),
    hmacKey: crypto.randomBytes(32),
    createdAt: new Date().toISOString()
  };
}

function generateIv() {
  return crypto.randomBytes(12);
}

function deriveFingerprint(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function safeJsonClone(value) {
  return JSON.parse(JSON.stringify(value));
}

module.exports = {
  generateSymmetricMaterial,
  generateIv,
  deriveFingerprint,
  safeJsonClone
};
