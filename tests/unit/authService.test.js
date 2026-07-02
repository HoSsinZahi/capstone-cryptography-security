const bcrypt = require("bcryptjs");
const { createSystem } = require("../../src/system");
const { AppError } = require("../../src/utils/errors");

describe("auth service", () => {
  test("register hashes password and rejects duplicates", () => {
    const { authService, store } = createSystem();

    const user = authService.register({
      email: "user@example.com",
      password: "StrongPass!234",
      role: "viewer"
    });

    expect(user.email).toBe("user@example.com");
    expect(store.users[0].passwordHash).not.toBe("StrongPass!234");
    expect(bcrypt.compareSync("StrongPass!234", store.users[0].passwordHash)).toBe(true);

    expect(() => authService.register({
      email: "user@example.com",
      password: "StrongPass!234",
      role: "viewer"
    })).toThrow(AppError);
  });

  test("weak password and login failures are rejected", () => {
    const { authService } = createSystem();

    expect(() => authService.register({
      email: "weak@example.com",
      password: "weak",
      role: "viewer"
    })).toThrow(AppError);

    authService.register({
      email: "login@example.com",
      password: "StrongPass!234",
      role: "viewer"
    });

    expect(() => authService.login({
      email: "login@example.com",
      password: "wrong"
    })).toThrow(AppError);
  });

  test("login returns a verifiable JWT", () => {
    const { authService } = createSystem();
    authService.register({
      email: "jwt@example.com",
      password: "StrongPass!234",
      role: "viewer"
    });

    const result = authService.login({
      email: "jwt@example.com",
      password: "StrongPass!234"
    });

    expect(result.token).toEqual(expect.any(String));
    const verified = authService.verifyToken(result.token);
    expect(verified.user.email).toBe("jwt@example.com");
  });
});
