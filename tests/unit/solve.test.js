const solve = require("../../src/solve");

jest.setTimeout(30000);

describe("solve workflow", () => {
  test("returns a structured capstone result", () => {
    const result = solve();

    expect(result.success).toBe(true);
    expect(result.verifiedJwt).toBe(true);
    expect(result.riskLevel).toEqual(expect.any(String));
    expect(result.alertsCount).toBeGreaterThan(0);
    expect(result.benchmarkSummary.fastestOperation).toEqual(expect.any(String));
    expect(result.reportSummary.projectName).toMatch(/Capstone Cryptography/);
  });
});
