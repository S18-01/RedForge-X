// Saves README screenshots of the running dashboard into ../docs/images.
//   npm run dev        (in one terminal, dashboard on http://localhost:3000 or set BASE_URL)
//   node scripts/capture-screenshots.mjs
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";

const base = process.env.BASE_URL ?? "http://localhost:3000";
const out = new URL("../../docs/images/", import.meta.url);
mkdirSync(out, { recursive: true });
const shots = [
  ["overview", "overview.png", 2000],
  ["alerts", "threat-alerts.png", 2000],
  ["fix-plan", "fix-plan.png", 4000],
  ["paths", "fix-map-3d.png", 9000],
];

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1500, height: 900 }, deviceScaleFactor: 2 });
for (const [tab, file, wait] of shots) {
  await page.goto(`${base}/?tab=${tab}`, { waitUntil: "load" });
  await page.waitForTimeout(wait);
  await page.screenshot({ path: new URL(file, out).pathname.replace(/^\/([A-Za-z]:)/, "$1") });
  console.log("saved", file);
}
await browser.close();
