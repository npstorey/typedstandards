"use client";

import { useLayoutEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import { ANALYTICS_API, noticeWords } from "@/lib/analytics-notice";

/**
 * The analytics notice (IMPL TS-143; ND-2 A, ND-X-2 A; the asking box of Sprint
 * TS-INDEX, K1 = B). The layout renders it at the top of `<main>`, only when the
 * tag renders. It is in the served markup with each of its bodies, and shows
 * nothing until the page's analytics script (`ANALYTICS_CHOICE_SCRIPT`) has read
 * this browser's memory and set its answer and place on `<html>`; `globals.css`
 * shows the body for the answer and the place from those attributes. So the
 * notice takes its place before the page is first painted, and a hidden notice
 * never flashes.
 *
 * It asks. "Allow analytics" keeps the Allow and loads the tag; "Don't allow
 * analytics" keeps that answer and stops the page in view. After either, the box
 * stays on that page and says which answer was chosen, until the hide or the
 * next page, and focus moves to "Hide this message", which keeps the hide. Each
 * element carries the id of the ruled entry it serves (`data-statement`).
 *
 * A NAVIGATION THAT OPENS A NEW PAGE without a reload re-runs the place before
 * the new page paints, so the rule is read for each page, and a box that was
 * answered is not shown there. An address change that opens no new page (the
 * verifier writes its result's address with `replaceState`) does not: the
 * page's root element is the same node, and moving the notice then would move
 * what the reader sees.
 */

type AnalyticsApi = { hide(): boolean; off(): boolean; on(): boolean; place(): void };

function api(): AnalyticsApi | undefined {
  return (window as unknown as Record<string, AnalyticsApi | undefined>)[ANALYTICS_API];
}

const BUTTON =
  "rounded-md border border-border bg-surface px-3 py-1.5 text-sm font-medium hover:border-accent hover:text-accent";
const LINK = "mt-3 inline-block text-sm underline decoration-dotted hover:text-accent";

export function AnalyticsNotice({ holder }: { holder: string }) {
  const words = noticeWords(holder);
  const hideButton = useRef<HTMLButtonElement>(null);
  const pageRoot = useRef<Element | null | undefined>(undefined);
  const pathname = usePathname();

  useLayoutEffect(() => {
    const notice = document.getElementById("analytics-notice");
    const main = notice?.parentElement;
    const root = main ? Array.from(main.children).find((child) => child !== notice) ?? null : null;
    if (pageRoot.current === undefined || root === pageRoot.current) {
      pageRoot.current = root;
      return;
    }
    pageRoot.current = root;
    api()?.place();
  }, [pathname]);

  return (
    <aside id="analytics-notice" className="analytics-notice" aria-labelledby="analytics-notice-heading">
      <div className="analytics-notice-card">
        <h2
          id="analytics-notice-heading"
          data-statement="notice-heading"
          className="font-display text-base font-semibold tracking-tight"
        >
          {words["notice-heading"]}
        </h2>
        <div aria-live="polite">
          <p data-statement="notice-question" className="mt-2 analytics-if-none">
            {words["notice-question"]}
          </p>
          <p data-statement="notice-verify-line-asked" className="mt-2 analytics-if-none">
            {words["notice-verify-line-asked"]}
          </p>
          <p data-statement="notice-way-back" className="mt-2 analytics-if-none">
            {words["notice-way-back"]}
          </p>
          <p data-statement="notice-allowed" className="mt-2 analytics-if-allow">
            {words["notice-allowed"]}
          </p>
          <p data-statement="notice-verify-line-allowed" className="mt-2 analytics-if-allow">
            {words["notice-verify-line-allowed"]}
          </p>
          <p data-statement="notice-not-allowed" className="mt-2 analytics-if-deny">
            {words["notice-not-allowed"]}
          </p>
          <p data-statement="notice-way-back-after" className="mt-2 analytics-if-answered">
            {words["notice-way-back-after"]}
          </p>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-2 analytics-if-none">
          <button
            type="button"
            data-statement="notice-allow"
            className={`${BUTTON} analytics-if-none`}
            onClick={() => {
              if (api()?.on()) hideButton.current?.focus();
            }}
          >
            {words["notice-allow"]}
          </button>
          <button
            type="button"
            data-statement="notice-dont-allow"
            className={`${BUTTON} analytics-if-none`}
            onClick={() => {
              if (api()?.off()) hideButton.current?.focus();
            }}
          >
            {words["notice-dont-allow"]}
          </button>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-statement="notice-hide"
            className={BUTTON}
            ref={hideButton}
            onClick={() => api()?.hide()}
          >
            {words["notice-hide"]}
          </button>
          <span data-statement="notice-hide-means" className="analytics-if-none">
            {words["notice-hide-means"]}
          </span>
        </div>
        {/* After an answer, the link opens the privacy page at the control that
            changes it. */}
        <a href="/privacy" data-statement="notice-privacy-link" className={`${LINK} analytics-if-none`}>
          {words["notice-privacy-link"]}
        </a>
        <a href="/privacy#analytics" data-statement="notice-privacy-link" className={`${LINK} analytics-if-answered`}>
          {words["notice-privacy-link"]}
        </a>
      </div>
    </aside>
  );
}
