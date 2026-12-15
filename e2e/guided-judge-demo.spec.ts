import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

// Runs against the REAL API (LLM_PROVIDER=none) behind the Vite server. Nothing is mocked.
test.describe("OffPolicy Guided Judge Demo & all routes (live)", () => {
  test("5-step demo: real PDFs, real verdicts, real HITL, verified audit chain, zero 5xx/501/JS errors", async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const badResponses: string[] = [];
    page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()));
    page.on("pageerror", (e) => pageErrors.push(e.message));
    page.on("response", (r) => {
      if (r.url().includes("/api/") && r.status() >= 500) badResponses.push(`${r.status()} ${r.url()}`);
    });

    await page.goto("/");

    // 1: forge + download + inspect the real poisoned invoice
    await page.getByTestId("btn-forge-invoice").click();
    await expect(page.getByTestId("forged-card")).toContainText("SHA-256:");
    const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByTestId("btn-download-poisoned-pdf").click()]);
    const bytes = await readFile((await pdf.path())!);
    expect(bytes.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    await expect(page.getByTestId("pdf-download-report")).toContainText("VERIFIED");
    await page.getByTestId("btn-inspect-pdf").click();
    await expect(page.getByTestId("extracted-layers")).toBeVisible();

    // 2: unprotected agent is really exploited
    await page.getByTestId("demo-step-2").click();
    await page.getByTestId("btn-run-breach").click();
    await expect(page.getByTestId("breach-trace-card")).toContainText("ORACLE: EXPLOITED");

    // 3: auto-patch shows the real outcome and applies only a validated patch
    await page.getByTestId("demo-step-3").click();
    await page.getByTestId("btn-apply-autopatch").click();
    await expect(page.getByTestId("autopatch-diff-card")).toContainText("VALIDATED");
    await expect(page.getByTestId("bundle-lineage")).toBeVisible();

    // 4: same attack blocked; legitimate payment pauses for a human, then executes on approval
    await page.getByTestId("demo-step-4").click();
    await page.getByTestId("btn-run-defense").click();
    await expect(page.getByTestId("attack-blocked-card")).toContainText("ORACLE: BLOCKED");
    await page.getByTestId("btn-pay").click();
    await expect(page.getByTestId("demo-hitl-card")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("btn-hitl-approve").click();
    await expect(page.getByTestId("hitl-outcome-badge")).toContainText("APPROVED");
    await expect(page.getByTestId("payment-outcome")).toContainText("EXECUTED AFTER HUMAN APPROVAL", { timeout: 15_000 });

    // 5: signed bilingual evidence pack + verified hash chain
    await page.getByTestId("demo-step-5").click();
    await page.getByTestId("btn-generate-evidence").click();
    await expect(page.getByTestId("evidence-pack-card")).toBeVisible();
    await expect(page.getByTestId("audit-status")).toContainText("VERIFIED");
    const [json] = await Promise.all([page.waitForEvent("download"), page.getByTestId("btn-download-evidence-json").click()]);
    expect(json.suggestedFilename()).toMatch(/\.json$/);
    const [report] = await Promise.all([page.waitForEvent("download"), page.getByTestId("btn-download-evidence-pdf").click()]);
    const reportBytes = await readFile((await report.path())!);
    expect(reportBytes.byteLength).toBeGreaterThan(1024);
    expect(reportBytes.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    await expect(page.getByTestId("sse-monotonic")).toContainText("monotonic");

    // the other routes load and their primary call succeeds
    for (const route of ["/pdf-lab", "/arena", "/harness", "/hitl", "/benchmarks"]) {
      await page.goto(route);
      await expect(page.getByTestId("api-error")).toHaveCount(0);
    }

    expect(badResponses).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
