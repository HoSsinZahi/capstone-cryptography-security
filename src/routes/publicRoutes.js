const express = require("express");

function createPublicRoutes({ cryptoService }) {
  const router = express.Router();

  router.get("/health", (req, res) => {
    res.json({
      success: true,
      status: "ok",
      service: "capstone-cryptography-security"
    });
  });

  router.get("/public/summary", (req, res) => {
    const keyHealth = cryptoService.keyHealth();
    const metrics = cryptoService.calculateMetrics();
    res.json({
      success: true,
      summary: {
        keyHealth,
        metrics,
        activeKeyVersion: keyHealth.activeVersion
      }
    });
  });

  return router;
}

module.exports = {
  createPublicRoutes
};
