import type { Metadata } from "next";
import { PHASE_PRODUCTION_BUILD } from "next/constants";
import { UsageStatement, usageMetadata } from "@/components/UsageStatement";
import { SITE_ANALYTICS } from "@/lib/site-analytics";
import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { lookupStoredUsage } from "@/lib/count-lookup";
import { storedUsageForPage } from "@/lib/publisher-index";

export const metadata: Metadata = usageMetadata(SITE_LOOKUP_COUNT);

/** The stored months are read again at most hourly; the daily check also regenerates the page after each run. */
export const revalidate = 3600;

/** `/usage` (typedstandards#188): lookups by finished month, from the lookup count
 *  (`SITE_LOOKUP_COUNT`, #143), and the link to the analytics dashboard
 *  (`SITE_ANALYTICS`). From phase T2 on, each finished month prints from the row
 *  the daily check stored for it. A failed read renders "unavailable" at build and
 *  keeps the last good copy at a regeneration (`storedUsageForPage`). */
export default async function UsagePage() {
  const usage = SITE_LOOKUP_COUNT
    ? storedUsageForPage(await lookupStoredUsage(), Date.now(), process.env.NEXT_PHASE === PHASE_PRODUCTION_BUILD)
    : null;
  return <UsageStatement analytics={SITE_ANALYTICS} usage={usage} />;
}
