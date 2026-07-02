const { isAppError } = require("../utils/errors");

function notFound(req, res, next) {
  next({ statusCode: 404, message: "Route not found.", code: "NOT_FOUND" });
}

function errorHandler(err, req, res, next) {
  const statusCode = isAppError(err) ? err.statusCode : err.statusCode || 500;
  res.status(statusCode).json({
    success: false,
    error: {
      code: err.code || "INTERNAL_SERVER_ERROR",
      message: err.message || "Unexpected error."
    }
  });
}

module.exports = {
  notFound,
  errorHandler
};
