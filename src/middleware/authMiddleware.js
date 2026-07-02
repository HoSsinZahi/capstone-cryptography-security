const { AppError } = require("../utils/errors");
const { ROLES } = require("../config/constants");

function createAuthMiddleware({ authService, auditService }) {
  function authenticate(req, res, next) {
    const header = req.headers.authorization || "";
    const [, token] = header.split(" ");
    try {
      const result = authService.verifyToken(token);
      req.user = result.user;
      req.jwt = result.decoded;
      next();
    } catch (error) {
      if (auditService) {
        auditService.log(auditService.events.ACCESS_DENIED, {
          reason: error.code || "AUTHENTICATION_FAILED",
          path: req.path
        });
      }
      next(error);
    }
  }

  function authorize(allowedRoles) {
    return (req, res, next) => {
      if (!req.user) {
        if (auditService) {
          auditService.log(auditService.events.ACCESS_DENIED, {
            reason: "AUTH_REQUIRED",
            path: req.path
          });
        }
        return next(new AppError(401, "Authentication required.", "AUTH_REQUIRED"));
      }

      if (req.user.role === ROLES.ADMIN) {
        return next();
      }

      if (!allowedRoles.includes(req.user.role)) {
        if (auditService) {
          auditService.log(auditService.events.ACCESS_DENIED, {
            reason: "FORBIDDEN",
            role: req.user.role,
            path: req.path
          });
        }
        return next(new AppError(403, "Forbidden.", "FORBIDDEN"));
      }

      return next();
    };
  }

  return {
    authenticate,
    authorize
  };
}

module.exports = {
  createAuthMiddleware
};
