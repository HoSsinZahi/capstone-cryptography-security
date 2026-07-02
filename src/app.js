const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { createSystem } = require("./system");
const { createAuthMiddleware } = require("./middleware/authMiddleware");
const { createPublicRoutes } = require("./routes/publicRoutes");
const { createAuthRoutes } = require("./routes/authRoutes");
const { createCryptoRoutes } = require("./routes/cryptoRoutes");
const { createAuditRoutes } = require("./routes/auditRoutes");
const { notFound, errorHandler } = require("./middleware/errorHandler");

function createApp(existingSystem) {
  const system = existingSystem || createSystem();
  const app = express();
  const authMiddleware = createAuthMiddleware({ authService: system.authService, auditService: system.auditService });

  app.use(helmet());
  app.use(rateLimit({ windowMs: 60 * 1000, max: 200 }));
  app.use(express.json({ limit: "1mb" }));

  app.use(createPublicRoutes(system));
  app.use(createAuthRoutes(system));
  app.use(createCryptoRoutes({ ...system, authMiddleware }));
  app.use(createAuditRoutes({ ...system, authMiddleware }));

  app.use(notFound);
  app.use(errorHandler);

  return { app, system };
}

module.exports = {
  createApp
};
