"use client";

import { useRef } from "react";
import { ANALYTICS_API, choiceWords } from "@/lib/analytics-notice";

/**
 * The way back (IMPL TS-143; the seat's ruling 7227111427, reading 7; N4 and N5
 * of Sprint TS-INDEX): this site has no settings surface, so the control that
 * changes the reader's answer about analytics in this browser is on the privacy
 * page, in its analytics section, which renders only when the tag renders.
 *
 * Three states, each in the served markup: no answer (both buttons), Allow kept
 * ("Don't allow analytics"), Don't allow kept ("Allow analytics"). `globals.css`
 * shows the one the page's analytics script set on `<html>`
 * (`data-analytics-answer`), before the page is first painted, and shows the
 * control only where the browser can keep the answer. "Allow analytics" loads
 * the tag at once. A press moves focus to the button the new state shows. Each
 * element carries the id of the ruled entry it serves, inside the container's
 * `analytics-choice`.
 */

type AnalyticsApi = { off(): boolean; on(): boolean };

function api(): AnalyticsApi | undefined {
  return (window as unknown as Record<string, AnalyticsApi | undefined>)[ANALYTICS_API];
}

const BUTTON =
  "rounded-md border border-border bg-surface px-3 py-1.5 text-sm font-medium hover:border-accent hover:text-accent";

export function AnalyticsChoice({ holder }: { holder: string }) {
  const words = choiceWords(holder);
  const allow = useRef<HTMLButtonElement>(null);
  const dontAllow = useRef<HTMLButtonElement>(null);
  return (
    <div data-statement="analytics-choice" className="analytics-choice rounded-md border border-border p-4">
      <div aria-live="polite">
        <p data-statement="privacy-choice-unanswered" className="analytics-if-none">
          {words["privacy-choice-unanswered"]}
        </p>
        <p data-statement="privacy-choice-allowed" className="analytics-if-allow">
          {words["privacy-choice-allowed"]}
        </p>
        <p data-statement="privacy-choice-not-allowed" className="analytics-if-deny">
          {words["privacy-choice-not-allowed"]}
        </p>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          data-statement="privacy-choice-allow"
          className={`${BUTTON} analytics-unless-allow`}
          ref={allow}
          onClick={() => {
            if (api()?.on()) dontAllow.current?.focus();
          }}
        >
          {words["privacy-choice-allow"]}
        </button>
        <button
          type="button"
          data-statement="privacy-choice-dont-allow"
          className={`${BUTTON} analytics-unless-deny`}
          ref={dontAllow}
          onClick={() => {
            if (api()?.off()) allow.current?.focus();
          }}
        >
          {words["privacy-choice-dont-allow"]}
        </button>
      </div>
    </div>
  );
}
