const { createMemoryStore } = require("./storage/memoryStore");
const { createAuditService } = require("./services/auditService");
const { createCryptoService } = require("./services/cryptoService");
const { createAuthService } = require("./services/authService");

function createSystem() {
  const store = createMemoryStore();
  const auditService = createAuditService(store);
  const cryptoService = createCryptoService({ store, auditService });
  const authService = createAuthService({ store, auditService, cryptoService });

  return {
    store,
    auditService,
    cryptoService,
    authService
  };
}

module.exports = {
  createSystem
};
