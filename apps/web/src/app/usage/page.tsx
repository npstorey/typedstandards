import type { Metadata } from "next";
import { PHASE_PRODUCTION_BUILD } from "next/constants";
import { UsageStatement, usageMetadata } from "@/components/UsageStatement";
import { SITE_ANALYTICS } from "@/lib/site-analytics";
import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { lookupMonths } from "@/lib/count-lookup";
import { usageForPage } from "@/lib/lookup-count";

export const metadata: Metadata = usageMetadata(SITE_LOOKUP_COUNT);

/** The totals are read again at most hourly, so a month's total appears within an hour of its end. */
export const revalidate = 3600;

/** `/usage` (typedstandards#188): lookups by finished month, from the lookup count
 *  (`SITE_LOOKUP_COUNT`, #143), and the link to the analytics dashboard
 *  (`SITE_ANALYTICS`). A failed read renders "unavailable" at build and keeps the
 *  last good copy at a regeneration (`usageForPage`). */
export default async function UsagePage() {
  const usage = SITE_LOOKUP_COUNT
    ? usageForPage(await lookupMonths(), Date.now(), process.env.NEXT_PHASE === PHASE_PRODUCTION_BUILD)
    : null;
  return <UsageStatement analytics={SITE_ANALYTICS} usage={usage} />;
}
