import type { ProjectCoverage, ScanSchema } from "@wafgap/shared";
import type { z } from "zod";
import { SUPPORTED_FRAMEWORKS } from "./coverage";

type Scan = Pick<z.infer<typeof ScanSchema>, "status" | "createdAt">;

/** Same as the backend's STALE_SCAN_MINUTES: an older unfinished scan is a crashed job. */
const STALE_SCAN_MS = 15 * 60_000;

export function scanInProgress(scan: Scan | undefined, now: Date): boolean {
  if (!scan || (scan.status !== "queued" && scan.status !== "running")) return false;
  return now.getTime() - Date.parse(scan.createdAt) < STALE_SCAN_MS;
}

export interface FirstRunNotice {
  title: string;
  body: string;
  scanning: boolean;
}

/** Why a project has no findings. Each case says only what the scan and the counts show. */
export function firstRunNotice({ latestScan, coverage, now }: { latestScan: Scan | undefined; coverage: ProjectCoverage | null; now: Date }): FirstRunNotice {
  if (scanInProgress(latestScan, now)) {
    return { scanning: true, title: "Scan in progress", body: "Reading your blocked requests from Cloudflare and matching them to your routes. This page updates by itself." };
  }
  if (latestScan?.status === "failed") {
    return { scanning: false, title: "The last scan failed", body: "The project page shows the error. WAFGap tries again about every 15 minutes." };
  }
  if (latestScan?.status !== "succeeded" || !coverage) {
    return { scanning: false, title: "No findings yet", body: "Findings appear when Cloudflare blocks an attack on one of your routes. WAFGap checks about every 15 minutes." };
  }

  const { total, unmatched } = coverage.blockedRequests;
  const days = `the last ${coverage.windowDays} days`;
  if (total === 0) {
    return {
      scanning: false,
      title: "No blocked requests to analyze",
      body: `Cloudflare reported no blocked requests on this project's hostnames in ${days}. If you expected some, check that the hostnames are right and that WAF rules are on for the zone.`,
    };
  }
  const d = coverage.discovery;
  if (d && d.routes.express + d.routes.nextjs === 0) {
    return { scanning: false, title: "No routes to match", body: `WAFGap found no ${SUPPORTED_FRAMEWORKS} routes in this repository, so blocked requests can't be analyzed. The project page has details.` };
  }
  if (unmatched === total) {
    const count = total === 1 ? "The 1 blocked request" : `All ${total.toLocaleString("en-US")} blocked requests`;
    return {
      scanning: false,
      title: "None of the blocked attacks targeted your routes",
      body: `${count} in ${days} went to paths that match no route in your repo. That's common: scanners probe paths like /wp-login.php on every site. A finding appears when an attack hits a route you have.`,
    };
  }
  return { scanning: false, title: "No findings yet", body: "Some blocked requests matched your routes. Their findings should appear after the next scan." };
}
