const express = require("express");
const { ROLES } = require("../config/constants");

function createCryptoRoutes({ cryptoService, authMiddleware, auditService }) {
  const router = express.Router();

  router.post("/crypto/encrypt", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.encrypt(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/decrypt", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.decrypt(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/hmac/sign", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.hmacSign(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/hmac/verify", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.hmacVerify(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/rsa/sign", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.rsaSign(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/rsa/verify", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.rsaVerify(req.body || {}) });
    } catch (error) {
      next(error);
    }
  });

  router.post("/crypto/rotate-key", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR]), (req, res, next) => {
    try {
      res.json({ success: true, data: cryptoService.rotateKey() });
    } catch (error) {
      next(error);
    }
  });

  router.get("/crypto/key-health", authMiddleware.authenticate, authMiddleware.authorize([ROLES.CRYPTO_OPERATOR, ROLES.SECURITY_ENGINEER, ROLES.AUDITOR]), (req, res) => {
    res.json({ success: true, data: cryptoService.keyHealth() });
  });

  router.get("/crypto/metrics", authMiddleware.authenticate, authMiddleware.authorize([ROLES.SECURITY_ENGINEER]), (req, res) => {
    res.json({ success: true, data: cryptoService.calculateMetrics() });
  });

  router.get("/crypto/alerts", authMiddleware.authenticate, authMiddleware.authorize([ROLES.SECURITY_ENGINEER]), (req, res) => {
    res.json({ success: true, data: cryptoService.buildAlerts() });
  });

  router.post("/crypto/benchmark", authMiddleware.authenticate, authMiddleware.authorize([ROLES.SECURITY_ENGINEER, ROLES.ADMIN]), (req, res) => {
    const benchmark = cryptoService.benchmark();
    auditService.log(auditService.events.BENCHMARK_EXECUTED, {
      operations: benchmark.operations.length,
      fastestOperation: benchmark.fastestOperation
    });
    res.json({ success: true, data: benchmark });
  });

  router.get("/crypto/report", authMiddleware.authenticate, authMiddleware.authorize([ROLES.SECURITY_ENGINEER, ROLES.AUDITOR]), (req, res) => {
    res.json({ success: true, data: cryptoService.generateReport() });
  });

  return router;
}

module.exports = {
  createCryptoRoutes
};
