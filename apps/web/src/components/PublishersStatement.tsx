import type { ReactNode } from "react";
import type { Metadata } from "next";
import { BARE_ID_ANCHOR } from "@/lib/host-directory";
import { SPECIFICATION } from "@/lib/site-config";
import { HOW_TO_PATH, INDEX_FILE_PATH, isHttpsAddress, type Publisher, type Publishers } from "@/lib/publisher-index";

/**
 * The body of `/publishers` (typedstandards#188, phase T2 of TS-INDEX): the
 * publisher index, the websites that declared themselves and that the daily
 * check listed, in the alphabet's order of their display names. Every word is a
 * ruled statement, matched by id (W0-08 to W0-13, W0-22). The list and its notes
 * render only when this build keeps the index (the lookup count is on);
 * without it, the page says where the index is kept. Nothing on the page makes
 * the reader's browser fetch from a publisher's website: its addresses are
 * plain links.
 */

const LINK = "underline decoration-dotted hover:text-accent";

/** The bare-identifier anchor as a bare hostname, from the verifier's own constant. */
const anchorHost = (() => {
  try {
    return new URL(BARE_ID_ANCHOR).host;
  } catch {
    return BARE_ID_ANCHOR;
  }
})();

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

/** The page's title and description (W0-08), in every build. */
export const publishersMetadata: Metadata = {
  title: "Publishers",
  description: "Websites that publish signed records and declared themselves to typedstandards.org, which does not vouch for them.",
};

function Preamble() {
  return (
    <div className="mt-10 border-l-2 border-border pl-4">
      <p data-statement="publishers-preamble-lead" className="font-mono text-xs uppercase tracking-[0.15em] text-muted">
        From <External href={SPECIFICATION.url}>the specification</External>, section 5.1:
      </p>
      <div data-statement="publishers-preamble" className="mt-3 space-y-1.5 text-sm leading-relaxed">
        <p>
          <strong>Corroboration ≠ truth.</strong> Consensus can be wrong.
        </p>
        <p>
          <strong>Contradiction ≠ falsity.</strong> The heretic is sometimes right.
        </p>
        <p>
          <strong>Identity strength ≠ topic authority.</strong> A credentialed outsider can be wrong; a pseudonymous
          insider can be right.
        </p>
        <p>
          <strong>The system surfaces signals; the consumer applies judgment.</strong>
        </p>
      </div>
      <p data-statement="publishers-preamble-plain" className="mt-4 text-sm leading-relaxed">
        A signer whose identity is well established can still be wrong about a subject. This site shows the signals;
        the judgment is yours.
      </p>
    </div>
  );
}

function Address({ value, label, id }: { value: string; label: string; id: string }) {
  return isHttpsAddress(value) ? (
    <External href={value}>
      <span data-statement={id}>{label}</span>
    </External>
  ) : (
    <span data-statement="publishers-cell-not-https" className="text-muted">
      not linked: not an https address
    </span>
  );
}

function NoneGiven() {
  return (
    <span data-statement="publishers-cell-none" className="text-muted">
      none given
    </span>
  );
}

function Count({ value }: { value: number | null }) {
  return value === null ? (
    <span data-statement="publishers-count-not-shown" className="text-sm text-muted">
      not shown
    </span>
  ) : (
    <span className="text-lg">{value.toLocaleString("en-US")}</span>
  );
}

function PublisherRow({ p }: { p: Publisher }) {
  const policies = [
    p.filterPolicy !== null && (
      <Address key="filter" value={p.filterPolicy} label="Filter policy" id="publishers-link-filter-policy" />
    ),
    p.governance !== null && <Address key="governance" value={p.governance} label="Governance" id="publishers-link-governance" />,
  ].filter(Boolean);
  return (
    <li className="border-b border-border py-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="font-display text-lg font-semibold tracking-tight">{p.displayName}</p>
          <p className="break-all font-mono text-sm">
            <External href={p.origin}>{p.origin}</External>
          </p>
        </div>
        <div className="flex gap-6 text-right">
          <div>
            <p data-statement="publishers-col-30" className="text-xs text-muted">
              Last 30 days
            </p>
            <Count value={p.counts ? p.counts.last30 : null} />
          </div>
          <div>
            <p data-statement="publishers-col-since" className="text-xs text-muted">
              Since listed
            </p>
            <Count value={p.counts ? p.counts.sinceListed : null} />
          </div>
        </div>
      </div>
      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm sm:grid-cols-[auto_1fr_auto_1fr]">
        <dt data-statement="publishers-col-listed" className="text-muted">
          Listed
        </dt>
        <dd>{longDay(p.listedDay)}</dd>
        <dt data-statement="publishers-col-checked" className="text-muted">
          Last checked
        </dt>
        <dd>{longDay(p.checkedDay)}</dd>
        <dt data-statement="publishers-col-records" className="text-muted">
          Records list
        </dt>
        <dd>
          {p.recordsList === null ? (
            <NoneGiven />
          ) : (
            <Address value={p.recordsList} label="Records list" id="publishers-col-records" />
          )}
        </dd>
        <dt data-statement="publishers-col-policy" className="text-muted">
          Policy
        </dt>
        <dd>
          {policies.length === 0 ? (
            <NoneGiven />
          ) : (
            policies.flatMap((el, i) => (i === 0 ? [el] : [<span key={`sep${i}`}> · </span>, el]))
          )}
        </dd>
      </dl>
      {p.host === anchorHost && (
        <p data-statement="publishers-anchor-note" className="mt-3 text-sm text-muted">
          {`Links that give only a record's hash or slug, and name no website, are looked up at ${anchorHost} and counted under it.`}
        </p>
      )}
      {p.mark === "unreachable" && (
        <p data-statement="publishers-mark-unreachable" className="mt-3 border-l-2 border-accent pl-3 text-sm">
          {`Its declaration or key registry could not be fetched on ${longDay(p.checkedDay)}. Last good check: ${longDay(p.goodDay ?? p.listedDay)}.`}
        </p>
      )}
      {p.mark === "failed" && (
        <p data-statement="publishers-mark-failed" className="mt-3 border-l-2 border-accent pl-3 text-sm">
          {`Its declaration did not pass the check on ${longDay(p.checkedDay)}. Last good check: ${longDay(p.goodDay ?? p.listedDay)}.`}
        </p>
      )}
    </li>
  );
}

function Listed({ publishers }: { publishers: Publisher[] }) {
  return (
    <>
      <div className="mt-12 flex items-end justify-between border-b border-border pb-2">
        <p className="sr-only">
          <span data-statement="publishers-col-publisher">Publisher</span>
          {", "}
          <span data-statement="publishers-col-website">Website</span>
        </p>
        <p data-statement="publishers-col-lookups" className="ml-auto font-mono text-xs uppercase tracking-[0.15em] text-muted">
          Lookups on this verifier
        </p>
      </div>
      <ul>
        {publishers.map((p) => (
          <PublisherRow key={p.origin} p={p} />
        ))}
      </ul>
      <section id="reading" className="mt-10">
        <h2 data-statement="publishers-notes-heading" className="font-display text-xl font-semibold tracking-tight">
          How to read this list
        </h2>
        <div className="mt-3 space-y-3 leading-relaxed">
          <p data-statement="publishers-order">Publishers are listed in alphabetical order, never by count.</p>
          <p data-statement="publishers-count-floor">
            The counts cover this verifier only: each is the number of times a link to a record on that website was
            opened here. Records are also verified offline and by other verifiers, and none of that is counted here. A
            count is a floor, not a measure of use.
          </p>
          <p data-statement="publishers-count-from-listed">
            A publisher&apos;s count starts on the day it was listed. Lookups before that day are not published. Days
            are in Coordinated Universal Time (UTC).
          </p>
          <p data-statement="publishers-daily-check">
            This site checks each listed publisher once a day. Its server fetches two files from the publisher&apos;s
            website, its declaration file and its key registry, and verifies them. The declaration file carries any
            withdrawal. Opening this page sends nothing from your browser to any publisher&apos;s website.
          </p>
          <p data-statement="publishers-last-checked">
            “Last checked” is the day of this site&apos;s latest check of that publisher, whether or not the check
            passed.
          </p>
          <p data-statement="publishers-mark-explained">
            A publisher whose declaration or key registry could not be fetched stays listed. It is marked with the day
            of that check and the day of its last good one. The mark says only that this site could not fetch those
            files that day.
          </p>
          <p data-statement="publishers-failed-explained">
            A publisher whose declaration was fetched but did not pass the check stays listed. It keeps the day it was
            listed, and is marked with the day of that check and the day of its last good one. Its count is not
            published until its declaration passes again. The count then covers every day since it was listed.
          </p>
          <p data-statement="publishers-failed-mark-means">
            The mark says only that the declaration did not pass that day. It says nothing about the publisher&apos;s
            records.
          </p>
        </div>
      </section>
    </>
  );
}

export function PublishersStatement({
  lookupCount,
  publishers,
}: {
  /** Whether this build keeps the index: the lookup count is on. */
  lookupCount: boolean;
  /** What the index shows, when this build keeps it; `null` when it does not. */
  publishers: Publishers | null;
}) {
  return (
    <div className="mx-auto max-w-3xl px-6 py-16">
      <p data-statement="publishers-eyebrow" className="font-mono text-xs uppercase tracking-[0.2em] text-muted">
        Publishers
      </p>
      <h1 data-statement="publishers-heading" className="mt-4 font-display text-3xl font-semibold tracking-tight">
        Publishers that declared themselves
      </h1>
      {lookupCount && (
        <p data-statement="publishers-intro" className="mt-4 max-w-2xl leading-relaxed text-muted">
          Websites that publish signed records and asked to be listed here. Each one signed a declaration with a key
          from its own key registry and serves it from its own website.
        </p>
      )}
      <div className="mt-6 space-y-3 leading-relaxed">
        <p data-statement="publishers-listing-unvouched">
          Being listed is informational. Each publisher&apos;s name is the one its own declaration gives, and this site
          does not check that it is true. It does not review what a publisher publishes or vouch for its records.
        </p>
        {lookupCount && (
          <p data-statement="publishers-declaration-checked">
            What this site does check is each declaration&apos;s signature: it must be made with a key that the
            website&apos;s own key registry lists as active.
          </p>
        )}
        <p data-statement="publishers-not-verifier">
          The verifier does not read this list. Being listed changes nothing about how a record verifies. It is not the
          “Known publisher” label, which comes from a separate list of publishers this site recognizes.
        </p>
      </div>
      <Preamble />
      {!lookupCount || publishers === null ? (
        <p data-statement="publishers-no-database" className="mt-10 leading-relaxed">
          This copy of the site keeps no publisher index, so it lists no publisher. The index is kept at{" "}
          <External href="https://typedstandards.org/publishers">typedstandards.org</External>.
        </p>
      ) : publishers.state === "listed" ? (
        <Listed publishers={publishers.publishers} />
      ) : publishers.state === "empty" ? (
        <p data-statement="publishers-empty" className="mt-10 leading-relaxed">
          No publisher is listed yet.
        </p>
      ) : (
        <p data-statement="publishers-unavailable" className="mt-10 leading-relaxed">
          The list could not be read just now. Try again later.
        </p>
      )}
      <div className="mt-10 space-y-3 border-t border-border pt-6 text-sm leading-relaxed text-muted">
        <p data-statement="publishers-declare-link">
          Publishers of signed records can read{" "}
          <a href={HOW_TO_PATH} className={LINK}>
            how to declare a website
          </a>
          , and what declaring makes public.
        </p>
        {lookupCount && (
          <p data-statement="publishers-file-link">
            The same list is served as a machine-readable file:{" "}
            <a href={INDEX_FILE_PATH} className={LINK}>
              {INDEX_FILE_PATH}
            </a>
            .
          </p>
        )}
      </div>
    </div>
  );
}
