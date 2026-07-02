class AppError extends Error {
  constructor(statusCode, message, code, details) {
    super(message);
    this.name = "AppError";
    this.statusCode = statusCode;
    this.code = code || "APP_ERROR";
    this.details = details || null;
  }
}

function isAppError(error) {
  return error && error.name === "AppError";
}

module.exports = {
  AppError,
  isAppError
};
