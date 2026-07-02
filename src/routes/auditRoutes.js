const express = require("express");
const { ROLES } = require("../config/constants");

function createAuditRoutes({ auditService, authMiddleware }) {
  const router = express.Router();

  router.get("/audit", authMiddleware.authenticate, authMiddleware.authorize([ROLES.AUDITOR]), (req, res) => {
    res.json({
      success: true,
      data: {
        count: auditService.count(),
        events: auditService.list()
      }
    });
  });

  return router;
}

module.exports = {
  createAuditRoutes
};
