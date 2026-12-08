import type { ReactNode } from "react";
import type { Metadata } from "next";
import { dashboardLabel, type AnalyticsConfig } from "@/lib/analytics";
import type { Usage } from "@/lib/lookup-count";

/**
 * The body of `/usage` (typedstandards#188, phase U of TS-INDEX): the lookup
 * count (typedstandards#143) as one total across all websites per finished UTC
 * month, printed only where at least three websites were looked up that month.
 * Every word is a ruled statement, matched by id (W0-01 to W0-05). The count's
 * words render only when this build counts (`usage` is set); the dashboard
 * section only when analytics is on and its dashboard address is set. The page
 * links to Plausible's public dashboard and prints none of its figures.
 */

const LINK = "underline decoration-dotted hover:text-accent";

function Section({ id, title, titleId, children }: { id: string; title: string; titleId: string; children: ReactNode }) {
  return (
    <section id={id} className="mt-10">
      <h2 data-statement={titleId} className="font-display text-xl font-semibold tracking-tight">
        {title}
      </h2>
      <div className="mt-3 space-y-3 leading-relaxed">{children}</div>
    </section>
  );
}

function External({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>
      {children}
    </a>
  );
}

/** A day, as the site writes one: `2026-11-29` → "November 29, 2026" (UTC). */
function longDay(day: string): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
    timeZone: "UTC",
  });
}

/** A month: `2026-11` → "November 2026" (UTC). */
function longMonth(month: string): string {
  return new Date(`${month}-01T00:00:00Z`).toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    timeZone: "UTC",
  });
}

/** The page's title, and its description where this build counts (W0-01). */
export function usageMetadata(lookupCount: boolean): Metadata {
  return lookupCount
    ? {
        title: "Usage",
        description: "Lookups counted by typedstandards.org across all websites, by finished month.",
      }
    : { title: "Usage" };
}

function Totals({ usage }: { usage: Usage }) {
  if (usage.state === "unavailable") {
    return (
      <p data-statement="usage-unavailable">
        The totals could not be read just now. Try again later.
      </p>
    );
  }
  if (usage.state === "none-yet") {
    return (
      <p data-statement="usage-none-yet">
        No month has ended since this site began counting.
      </p>
    );
  }
  return (
    <table className="w-full max-w-md">
      <thead>
        <tr className="border-b border-border">
          <th data-statement="usage-col-month" className="py-2 text-left font-medium">
            Month
          </th>
          <th data-statement="usage-col-lookups" className="py-2 text-right font-medium">
            Lookups, all websites
          </th>
        </tr>
      </thead>
      <tbody>
        {usage.rows.map((row) => (
          <tr key={row.month} className="border-b border-border">
            <td className="py-2">{longMonth(row.month)}</td>
            <td className="py-2 text-right">
              {row.lookups === null ? (
                <span data-statement="usage-cell-withheld" className="text-muted">
                  not shown
                </span>
              ) : (
                row.lookups.toLocaleString("en-US")
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function LookupSection() {
  return (
    <Section id="counted" title="What is counted" titleId="usage-lookup-heading">
      <p data-statement="usage-lookup-defined">
        A lookup is one opening of a link to a record, whether or not it verifies.
      </p>
      <p data-statement="usage-by-lookup">
        The count is by lookup, not by person: opening the same link twice counts
        twice. It keeps the website of the record and the day, and nothing about
        who opened the link.
      </p>
      <div data-statement="usage-not-counted" className="space-y-3">
        <p>Not counted:</p>
        <ul className="list-disc space-y-1.5 pl-6">
          <li>what you type or paste into the verifier</li>
          <li>a saved bundle you drop in</li>
          <li>
            links to records at addresses that are not public website names, such
            as an IP address or localhost
          </li>
          <li>
            automatic requests from crawlers, link previews and browsers loading
            pages in advance
          </li>
        </ul>
      </div>
      <p data-statement="usage-floor">
        These totals cover this verifier only. Records are also verified offline
        and by other verifiers, and none of that is counted here. Each total is a
        floor, not a measure of use.
      </p>
      <p data-statement="usage-privacy-link">
        <a href="/privacy#lookups" className={LINK}>
          The privacy page
        </a>{" "}
        says what the count keeps, and how to verify without being counted.
      </p>
    </Section>
  );
}

/**
 * The asking day (`{asking-day}`, the notice phase of TS-INDEX): the first whole
 * UTC day on which production serves the asking analytics box, `YYYY-MM-DD`, read
 * from the served page after the deploy. `null` until then, and while it is
 * `null`, `usage-counts-differ` does not render.
 */
export const ASKING_DAY: string | null = "2026-12-09";

/**
 * The dashboard section. Where `usage-counts-differ` renders (the count on and
 * `ASKING_DAY` set) it sits between the two statements; elsewhere the section is
 * the two statements alone, with no empty slot between them, so a build where
 * it does not render serves the section byte for byte as before.
 */
function DashboardSection({ dashboardUrl, count }: { dashboardUrl: string; count: boolean }) {
  const dashboard = (
    <p data-statement="usage-dashboard">
      Plausible&apos;s counts for this site are public: anyone can see them at{" "}
      <External href={dashboardUrl}>{dashboardLabel(dashboardUrl)}</External>.
      They are Plausible&apos;s counts of visitors to this site&apos;s pages, not
      counts of lookups, and this page shows none of them.
    </p>
  );
  const analyticsLink = (
    <p data-statement="usage-analytics-link">
      <a href="/privacy#analytics" className={LINK}>
        The privacy page
      </a>{" "}
      describes this site&apos;s analytics.
    </p>
  );
  if (count && ASKING_DAY !== null) {
    return (
      <Section id="dashboard" title="Plausible's public dashboard" titleId="usage-dashboard-heading">
        {dashboard}
        <p data-statement="usage-counts-differ">
          {`The dashboard's visitors and this page's lookups are counted differently, so the numbers differ. Each lookup is one opening of a link to a record, so one visitor can add several. Plausible counts only visitors whose browser ran Plausible's script, and since ${longDay(ASKING_DAY)} only those who allowed analytics. A lookup total adds the lookups of every day counted in its month; the dashboard can show a single day.`}
        </p>
        {analyticsLink}
      </Section>
    );
  }
  return (
    <Section id="dashboard" title="Plausible's public dashboard" titleId="usage-dashboard-heading">
      {dashboard}
      {analyticsLink}
    </Section>
  );
}

export function UsageStatement({
  analytics,
  usage,
}: {
  analytics: AnalyticsConfig | null;
  /** What the lookup count shows, when this build counts; `null` when it does not. */
  usage: Usage | null;
}) {
  const dashboardUrl = analytics?.service === "plausible" ? analytics.dashboardUrl : undefined;
  return (
    <div className="mx-auto max-w-3xl px-6 py-16">
      <p data-statement="usage-eyebrow" className="font-mono text-xs uppercase tracking-[0.2em] text-muted">
        Usage
      </p>
      <h1 data-statement="usage-heading-lookups" className="mt-4 font-display text-3xl font-semibold tracking-tight">
        Lookups by month
      </h1>
      {usage ? (
        <>
          <p data-statement="usage-intro" className="mt-4 max-w-2xl leading-relaxed text-muted">
            How many times a link to a record was opened on this site&apos;s
            verifier, across all websites, by finished month.
          </p>
          <div className="mt-10 space-y-3 leading-relaxed">
            <Totals usage={usage} />
            <p data-statement="usage-months-rule">
              A month&apos;s total appears after the month ends. Months and days are
              counted in Coordinated Universal Time (UTC).
            </p>
            <p data-statement="usage-withheld-listed">
              A month&apos;s total is published only if at least three websites were
              looked up on days when they were not on{" "}
              <a href="/publishers" className={LINK}>
                the Publishers page
              </a>
              . The rule makes it harder to work out, from the totals and the listed
              counts, how often one or two unlisted websites were looked up.
            </p>
            {usage.state === "months" && usage.firstDay !== null && (
              <p data-statement="usage-first-day">
                {`The first day counted is ${longDay(usage.firstDay)}, so the total for ${longMonth(usage.firstDay.slice(0, 7))} covers only part of that month.`}
              </p>
            )}
          </div>
          <LookupSection />
        </>
      ) : (
        <p data-statement="usage-count-off" className="mt-8 leading-relaxed">
          This copy of the site does not count lookups, so it has no totals to show.
        </p>
      )}
      {dashboardUrl && <DashboardSection dashboardUrl={dashboardUrl} count={usage !== null} />}
    </div>
  );
}
