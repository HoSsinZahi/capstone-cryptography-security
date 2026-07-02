const { PASSWORD_POLICY } = require("../config/constants");

function validatePassword(password) {
  if (typeof password !== "string") {
    return { valid: false, reason: "Password must be a string." };
  }

  if (password.length < PASSWORD_POLICY.minLength) {
    return { valid: false, reason: `Password must be at least ${PASSWORD_POLICY.minLength} characters.` };
  }

  if (!PASSWORD_POLICY.upper.test(password)) {
    return { valid: false, reason: "Password must include an uppercase letter." };
  }

  if (!PASSWORD_POLICY.lower.test(password)) {
    return { valid: false, reason: "Password must include a lowercase letter." };
  }

  if (!PASSWORD_POLICY.digit.test(password)) {
    return { valid: false, reason: "Password must include a digit." };
  }

  if (!PASSWORD_POLICY.special.test(password)) {
    return { valid: false, reason: "Password must include a special character." };
  }

  return { valid: true };
}

module.exports = {
  validatePassword
};
