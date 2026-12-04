import type { ReactNode } from "react";
import type { Metadata } from "next";
import { DECLARED_HOSTS_FILE, INDEX_ORIGIN } from "@/lib/publisher-index";

/**
 * The body of `/publishers/declare` (typedstandards#188, phase T2 of TS-INDEX):
 * what declaring makes public (W0-14), before the steps (W0-15), then
 * withdrawing and removal (W0-16, W0-22 = C). Every word is a ruled statement,
 * matched by id, in every build. The commands are the CLI README's walk-through
 * (`packages/cli/README.md:308-356`) run through npx; each sits on a line of its
 * own and wraps only between its arguments.
 */

const LINK = "underline decoration-dotted hover:text-accent";

/** The repository, as the header links it. */
export const REPOSITORY_URL = "https://github.com/npstorey/typedstandards";

/** The how-to page's commands (W0-15, W0-16), with the host in angle brackets. */
export const DECLARE_COMMANDS = {
  declare: "npx @typedstandards/cli declare --input host.json > declaration.json",
  view: "npx @typedstandards/cli view --signed declaration.json --visibility public --trust-registry-url https://<your-host>/.well-known/typed-publisher.json > typed-host.json",
  verify: "npx @typedstandards/cli verify --input typed-host.json",
  withdraw: "npx @typedstandards/cli withdraw --input withdraw.json > withdrawal.json",
  withdrawView:
    "npx @typedstandards/cli view --signed declaration.json --visibility public --trust-registry-url https://<your-host>/.well-known/typed-publisher.json --withdrawal withdrawal.json > typed-host.json",
} as const;

/** The declaration's fixed address, with the host in angle brackets. */
export const DECLARATION_ADDRESS_SAMPLE = "https://<your-host>/.well-known/typed-host.json";

/** The page's title and description (W0-14), in every build. */
export const declareMetadata: Metadata = {
  title: "Declare a website",
  description:
    "How a website that publishes signed records declares itself to the publisher index on typedstandards.org, and what declaring makes public.",
};

function External({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>
      {children}
    </a>
  );
}

function Code({ children }: { children: ReactNode }) {
  return <code className="font-mono text-[0.9em]">{children}</code>;
}

/**
 * A command on a line of its own. It wraps only at the spaces between its
 * arguments, never inside one; an argument wider than the column scrolls inside
 * the block, not the page.
 */
function Command({ text }: { text: string }) {
  return (
    <pre className="mt-2 overflow-x-auto rounded border border-border px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap">
      <code data-command="">
        {text.split(" ").flatMap((arg, i) => [
          ...(i === 0 ? [] : [" "]),
          <span key={i} className="whitespace-nowrap">
            {arg}
          </span>,
        ])}
      </code>
    </pre>
  );
}

function Heading({ id, statement, children }: { id: string; statement: string; children: ReactNode }) {
  return (
    <h2 id={id} data-statement={statement} className="mt-12 font-display text-xl font-semibold tracking-tight">
      {children}
    </h2>
  );
}

export function DeclareStatement() {
  return (
    <div className="mx-auto max-w-3xl px-6 py-16">
      <p data-statement="declare-eyebrow" className="font-mono text-xs uppercase tracking-[0.2em] text-muted">
        Publishers
      </p>
      <h1 data-statement="declare-heading" className="mt-4 font-display text-3xl font-semibold tracking-tight">
        Declare your website
      </h1>
      <p data-statement="declare-intro" className="mt-4 max-w-2xl leading-relaxed text-muted">
        A website that publishes signed records can ask to be listed in the publisher index on typedstandards.org,
        which{" "}
        <a href="/publishers" className={LINK}>
          the Publishers page
        </a>{" "}
        shows. It declares itself with one signed record, served from the website itself, and one pull request. Read
        what declaring makes public before you start.
      </p>

      <Heading id="public" statement="declare-public-heading">
        What declaring makes public
      </Heading>
      <ol className="mt-3 list-decimal space-y-3 pl-6 leading-relaxed">
        <li data-statement="declare-public-listing">
          Your website is listed on the Publishers page of typedstandards.org, and in the machine-readable file of the
          same list. It is listed under the display name your declaration gives, with the day you were listed and the
          day of the latest check.
        </li>
        <li data-statement="declare-public-links">
          The listing links to your website, and to your records list and your policies when your declaration gives
          their https addresses. typedstandards.org links to them. It does not crawl or copy your records.
        </li>
        <li data-statement="declare-public-count">
          The number of lookups of your records on the typedstandards.org verifier is published beside your listing.
          It covers the last 30 days, and the time since the day you were listed. Lookups from before that day are not
          published. The list is alphabetical, never ordered by count.
        </li>
        <li data-statement="declare-public-origin">
          Your website&apos;s origin is written in a public file of the typedstandards repository. The
          repository&apos;s history keeps it even after you withdraw or it is removed from the file.
        </li>
        <li data-statement="declare-public-pr-and-commit">
          The pull request, the account that opens it, and the report of the check on that pull request are public in
          the typedstandards repository. So are the name and email address in its commit. All of it stays public after
          a withdrawal.
        </li>
      </ol>
      <div className="mt-3 space-y-3 leading-relaxed">
        <p data-statement="declare-public-not">
          Declaring gives your records nothing in the verifier, which does not read the index. The “Known publisher”
          label is a separate step that typedstandards.org decides.
        </p>
        <p data-statement="declare-public-withdraw">
          You can withdraw at any time; Withdrawing, below, gives the steps. Withdrawing takes your listing and your
          published count off the Publishers page and the machine-readable file. It does not take your origin out of
          the repository&apos;s history, and it does not remove the pull request or copies others made.
        </p>
      </div>

      <Heading id="steps" statement="declare-steps-heading">
        How to declare
      </Heading>
      <ol className="mt-3 list-decimal space-y-3 pl-6 leading-relaxed">
        <li data-statement="declare-step-own-origin">
          Use an origin that is yours alone. An origin is your website&apos;s https address with no path and no / at
          the end, for example https://&lt;your-host&gt;. Write an internationalized name in its ASCII form. Serve your
          declaration file, your key registry and your records from that one origin. The declaration file and the key
          registry must be there. No check looks at where your records are, but lookups are counted under the website
          a record is fetched from. Records served from another origin are not in your count. A website shared with
          other accounts or projects cannot be listed: give your website a custom domain or subdomain first.
        </li>
        <li data-statement="declare-step-write">
          Write the declaration&apos;s input, <Code>host.json</Code>. It must give your origin, a display name you
          choose, and the name of this index, {INDEX_ORIGIN}. It must also name the signer, with the identifier and
          the key id your key registry lists. It may give the addresses of your records list and your policies.
        </li>
        <li data-statement="declare-step-sign">
          Sign it with a key your key registry lists as active. The command-line tool reads that key&apos;s seed from
          the environment variable <Code>TYPEDSTANDARDS_SIGNING_SEED_B64</Code>, and signs with it:
          <Command text={DECLARE_COMMANDS.declare} />
        </li>
        <li data-statement="declare-step-view">
          Build your declaration file from the signed declaration, naming your key registry&apos;s address:
          <Command text={DECLARE_COMMANDS.view} />
        </li>
        <li data-statement="declare-step-verify">
          Check the file with the command-line tool before you serve it:
          <Command text={DECLARE_COMMANDS.verify} />
        </li>
        <li data-statement="declare-step-serve-file">
          Serve the declaration file, <Code>typed-host.json</Code>, from your website at {DECLARATION_ADDRESS_SAMPLE}.
          Keep <Code>declaration.json</Code>: a withdrawal is built from it.
        </li>
        <li data-statement="declare-step-pr">
          Open a pull request in <External href={REPOSITORY_URL}>the typedstandards repository</External> that adds
          your origin, and nothing else, to <Code>{DECLARED_HOSTS_FILE}</Code>. The pull request runs the check and
          reports the reason for any refusal.
        </li>
        <li data-statement="declare-step-sign-off">
          Sign off the commit in that pull request: <Code>git commit -s</Code> adds a <Code>Signed-off-by</Code> line
          with your name and email address. The repository requires that line on every commit.
        </li>
        <li data-statement="declare-step-merge">
          A maintainer of the typedstandards repository reads the pull request&apos;s checklist and merges it once its
          checks pass.
        </li>
        <li data-statement="declare-step-listed">
          After the pull request is merged, typedstandards.org checks your website once a day. You are listed at the
          first check that passes. That day, in Coordinated Universal Time (UTC), is your listed day.
        </li>
      </ol>
      <div className="mt-3 space-y-3 leading-relaxed">
        <p data-statement="declare-no-timestamp">
          A declaration needs no timestamp and no transparency-log entry. If it carries either one, the check verifies
          it too, and refuses a declaration whose timestamp or log entry fails.
        </p>
        <p data-statement="declare-daily-check">
          The daily check fetches two files from your website: your declaration file, which carries any withdrawal,
          and your key registry. It does not read your records. If the declaration file or the key registry cannot be
          fetched, your listing stays. It is marked with the day of that check and the day of the last good one.
        </p>
        <p data-statement="declare-failed-check">
          A later check may fetch your declaration and find that it does not pass, for example after a key change.
          Your listing then stays, marked, and keeps its listed day. Your count is not published until you serve a
          declaration that passes. It then covers every day since your listed day.
        </p>
        <p data-statement="declare-refusals-pointer">
          If the check refuses a declaration, it gives the reason and what to change.
        </p>
      </div>

      <Heading id="withdrawing" statement="declare-withdraw-heading">
        Withdrawing
      </Heading>
      <div className="mt-3 space-y-3 leading-relaxed">
        <p data-statement="declare-withdraw-leaves">
          At the next daily check, your website leaves the Publishers page and the machine-readable file, and your
          published count leaves with them. A withdrawn website stays off the list even when it cannot be reached.
        </p>
        <p data-statement="declare-withdraw-remains">
          Your origin stays in the repository&apos;s file until a pull request removes it, and in its history after
          that. typedstandards.org cannot remove copies others made of the Publishers page, the machine-readable file
          or the repository. Those copies may still hold your name and count.
        </p>
        <p data-statement="declare-withdraw-pr-and-commit">
          The pull request that added your website stays public in the typedstandards repository. So do the account
          that opened it, the name and email address in its commit, and the report of the check on that pull request.
        </p>
        <p data-statement="declare-withdraw-private">
          After you withdraw, lookups of your records are still counted. They are published only inside
          typedstandards.org&apos;s monthly total across all websites, as for any website that is not listed.
        </p>
        <p data-statement="declare-withdraw-not-by-removal">
          Taking your declaration off your website does not withdraw it: your listing stays, marked, and its count is
          still published.
        </p>
        <div data-statement="declare-withdraw-sign">
          <p>
            To withdraw, sign a withdrawal of your declaration with the key that signed it. Its input,{" "}
            <Code>withdraw.json</Code>, gives the declaration&apos;s <Code>envelopeHash</Code> as{" "}
            <Code>targetNodeId</Code>, a reason, and the declaration&apos;s signer. The command-line tool signs it:
          </p>
          <Command text={DECLARE_COMMANDS.withdraw} />
        </div>
        <div data-statement="declare-withdraw-serve">
          <p>Then build your declaration file again with the withdrawal in it:</p>
          <Command text={DECLARE_COMMANDS.withdrawView} />
          <p className="mt-2">Check it as before, and serve it at the same address.</p>
        </div>
        <p data-statement="declare-withdraw-lost-key">
          If you can no longer sign with the key that signed your declaration, open a pull request that removes your
          origin from the repository&apos;s file. Your website leaves the Publishers page and the machine-readable file
          at the next daily check after it is merged.
        </p>
        <p data-statement="declare-withdraw-again">
          If you declare again, you are listed with a new listed day, and your published count starts again from that
          day.
        </p>
      </div>

      <Heading id="removal" statement="declare-removal-heading">
        Removal
      </Heading>
      <div className="mt-3 space-y-3 leading-relaxed">
        <p data-statement="declare-removal-rule">
          Without a request from the website, typedstandards.org removes a listing for two reasons: the listing
          impersonates another person or organization, or the website serves malware. Such a removal is a pull request
          that takes the website&apos;s origin out of the repository&apos;s file and states the reason.
        </p>
        <p data-statement="declare-removal-on-request">
          A website can also ask for its own removal, by a pull request that takes its origin out of the
          repository&apos;s file. A maintainer merges it once the request is confirmed to come from that website.
        </p>
        <p data-statement="declare-removal-effect">
          A removed website leaves the Publishers page and the machine-readable file, and its published count leaves
          with them. Its origin stays in the repository&apos;s history.
        </p>
        <p data-statement="declare-removal-report">
          To report a listing, or to question a removal, open an issue in{" "}
          <External href={REPOSITORY_URL}>the typedstandards repository</External>.
        </p>
      </div>
    </div>
  );
}
