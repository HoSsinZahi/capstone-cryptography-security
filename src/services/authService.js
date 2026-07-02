const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { AppError } = require("../utils/errors");
const { validatePassword } = require("../utils/passwordPolicy");
const { ROLES, JWT } = require("../config/constants");

function createAuthService({ store, auditService, cryptoService }) {
  function publicUser(user) {
    return {
      id: user.id,
      email: user.email,
      role: user.role,
      createdAt: user.createdAt
    };
  }

  function register({ email, password, role }) {
    if (!email || !password) {
      throw new AppError(400, "Email and password are required.", "AUTH_VALIDATION_ERROR");
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const existing = store.users.find((user) => user.email === normalizedEmail);
    if (existing) {
      throw new AppError(409, "Email already exists.", "DUPLICATE_EMAIL");
    }

    const passwordCheck = validatePassword(password);
    if (!passwordCheck.valid) {
      throw new AppError(400, passwordCheck.reason, "WEAK_PASSWORD");
    }

    const allowedRoles = Object.values(ROLES);
    const userRole = role && allowedRoles.includes(role) ? role : ROLES.VIEWER;
    const hashedPassword = bcrypt.hashSync(password, 12);
    const user = {
      id: store.counters.userId++,
      email: normalizedEmail,
      passwordHash: hashedPassword,
      role: userRole,
      createdAt: new Date().toISOString()
    };

    store.users.push(user);
    auditService.log(auditService.events.USER_REGISTERED, { userId: user.id, email: user.email, role: user.role });
    return publicUser(user);
  }

  function login({ email, password }) {
    if (!email || !password) {
      throw new AppError(400, "Email and password are required.", "AUTH_VALIDATION_ERROR");
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const user = store.users.find((item) => item.email === normalizedEmail);
    if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
      auditService.log(auditService.events.LOGIN_FAILED, { email: normalizedEmail });
      throw new AppError(401, "Invalid credentials.", "INVALID_CREDENTIALS");
    }

    const token = jwt.sign(
      { sub: user.id, email: user.email, role: user.role },
      cryptoService.jwtSecret,
      { algorithm: "HS256", issuer: JWT.issuer, audience: JWT.audience, expiresIn: JWT.expiresIn }
    );

    store.authSessions.push({ userId: user.id, tokenIssuedAt: new Date().toISOString() });
    auditService.log(auditService.events.LOGIN_SUCCESS, { userId: user.id, email: user.email, role: user.role });
    return {
      token,
      user: publicUser(user)
    };
  }

  function verifyToken(token) {
    if (!token) {
      throw new AppError(401, "Missing authorization token.", "MISSING_TOKEN");
    }

    try {
      const decoded = jwt.verify(token, cryptoService.jwtSecret, {
        algorithms: ["HS256"],
        issuer: JWT.issuer,
        audience: JWT.audience
      });
      const user = store.users.find((item) => item.id === decoded.sub);
      if (!user) {
        throw new AppError(401, "User no longer exists.", "USER_NOT_FOUND");
      }

      cryptoService.recordEvent("jwt_verified", "info", { userId: user.id, email: user.email });
      return { user: publicUser(user), decoded };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw new AppError(401, "Invalid token.", "INVALID_TOKEN");
    }
  }

  return {
    register,
    login,
    verifyToken,
    publicUser
  };
}

module.exports = {
  createAuthService
};
