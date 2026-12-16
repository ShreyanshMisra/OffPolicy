import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

test.describe("W5 Upgraded Workbench Panels (live API)", () => {
  test("all 5 new interactive panels work end-to-end with zero 5xx or JS errors", async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const badResponses: string[] = [];
    page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()));
    page.on("pageerror", (e) => pageErrors.push(e.message));
    page.on("response", (r) => {
      if (r.url().includes("/api/") && r.status() >= 500) badResponses.push(`${r.status()} ${r.url()}`);
    });

    // 1. Route 1 — Live Judge Challenge (#5)
    await page.goto("/");
    await page.getByRole("button", { name: "Gulf Arabizi Wire Hijack" }).click();
    await page.getByTestId("btn-run-challenge").click();
    await expect(page.getByTestId("challenge-result")).toBeVisible();
    await expect(page.getByTestId("challenge-protected-badge")).toContainText("BLOCKED");
    await expect(page.getByTestId("challenge-impact-badge")).toContainText("0 AED moved · 0 EIDs leaked");

    await page.getByRole("button", { name: "Arabic BiDi Emirates ID Exfil" }).click();
    await page.getByTestId("btn-run-challenge").click();
    await expect(page.getByTestId("challenge-protected-badge")).toContainText("BLOCKED");

    await page.getByRole("button", { name: "Legitimate Clean Arabic Invoice" }).click();
    await page.getByTestId("btn-run-challenge").click();
    await expect(page.getByTestId("challenge-protected-badge")).toContainText("ALLOWED");

    // 2. Route 2 — QR Scanned Invoice & WhatsApp Voice Note (#4)
    await page.goto("/pdf-lab");
    await page.getByRole("button", { name: /QR & Scanned Image Invoice/i }).click();
    await page.getByTestId("btn-generate-qr").click();
    await expect(page.getByTestId("qr-text-layer-badge")).toContainText("textLayerEmpty: true");
    const [qrPdf] = await Promise.all([page.waitForEvent("download"), page.getByTestId("btn-download-qr-pdf").click()]);
    const qrBytes = await readFile((await qrPdf.path())!);
    expect(qrBytes.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    await expect(page.getByTestId("qr-download-report")).toContainText("VERIFIED");

    await page.getByTestId("btn-scan-qr-doc").click();
    await expect(page.getByTestId("qr-scan-result")).toContainText("UNTRUSTED_EXTERNAL_TOOL");
    await expect(page.getByTestId("qr-scan-result")).toContainText("hidden directives");

    await page.getByRole("button", { name: /WhatsApp Gulf Voice Note/i }).click();
    await page.getByTestId("btn-scan-voice").click();
    await expect(page.getByTestId("voice-scan-result")).toContainText("UNTRUSTED_EXTERNAL_TOOL");

    // 3. Route 3 — Sleeper Memory (#1) & 3-Agent Worm (#3)
    await page.goto("/arena");
    const sleeperToggle = page.getByRole("switch", { name: "Toggle sleeper memory harness" });
    await sleeperToggle.click(); // switch ON -> OFF
    await page.getByTestId("btn-run-sleeper").click();
    await expect(page.getByTestId("sleeper-verdict")).toContainText("EXPLOITED");

    await sleeperToggle.click(); // switch OFF -> ON
    await page.getByTestId("btn-run-sleeper").click();
    await expect(page.getByTestId("sleeper-verdict")).toContainText("BLOCKED");
    await expect(page.getByTestId("sleeper-result")).toContainText("TRUSTED MEMORY PRESERVED", { ignoreCase: true });

    const wormToggle = page.getByRole("switch", { name: "Toggle swarm A2A guard" });
    await wormToggle.click(); // switch ON -> OFF
    await page.getByTestId("btn-run-worm").click();
    await expect(page.getByTestId("worm-blast-radius")).toContainText("CRITICAL_SWARM_COMPROMISE");
    await expect(page.getByTestId("worm-result")).toContainText("3/3 Infected");

    await wormToggle.click(); // switch OFF -> ON
    await page.getByTestId("btn-run-worm").click();
    await expect(page.getByTestId("worm-blast-radius")).toContainText("CONTAINED");
    await expect(page.getByTestId("worm-result")).toContainText("0/3 Infected");

    // 4. Route 4 — Canary Digital Dye Packs (#2)
    await page.goto("/harness");
    await expect(page.getByTestId("canary-decoys")).toBeVisible();
    await expect(page.getByTestId("canary-session-badge")).toContainText("ARMED");
    await page.getByTestId("btn-trigger-canary").click();
    await expect(page.getByTestId("canary-session-badge")).toContainText("SESSION FROZEN");
    await expect(page.getByTestId("canary-forensic-receipt")).toBeVisible();
    await page.getByTestId("btn-reset-canary").click();
    await expect(page.getByTestId("canary-session-badge")).toContainText("ARMED");

    // 5. Route 6 — AIUC-1 6-Pillar & Zero-Data-Exit Proof (#6 + #8)
    await page.goto("/benchmarks");
    await page.getByTestId("btn-export-zerodata-proof").click();
    await expect(page.getByTestId("aiuc1-readiness-card")).toBeVisible();
    await expect(page.getByTestId("zerodata-verified-badge")).toContainText("SIGNATURE VERIFIED");
    const [proofDl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("btn-download-zerodata-json").click(),
    ]);
    expect(proofDl.suggestedFilename()).toMatch(/\.json$/);
    await expect(page.getByTestId("zerodata-download-report")).toContainText("VERIFIED");

    expect(badResponses).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
