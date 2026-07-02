const express = require("express");

function createAuthRoutes({ authService }) {
  const router = express.Router();

  router.post("/auth/register", (req, res, next) => {
    try {
      const user = authService.register(req.body || {});
      res.status(201).json({ success: true, user });
    } catch (error) {
      next(error);
    }
  });

  router.post("/auth/login", (req, res, next) => {
    try {
      const result = authService.login(req.body || {});
      res.json({ success: true, ...result });
    } catch (error) {
      next(error);
    }
  });

  return router;
}

module.exports = {
  createAuthRoutes
};
