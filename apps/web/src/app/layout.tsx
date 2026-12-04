import type { Metadata } from "next";
import { Space_Grotesk, Noto_Sans } from "next/font/google";
import Link from "next/link";
import { EXPRESS_INTEREST_URL, SPONSOR_LINE } from "@/lib/site-config";
import { SITE_ANALYTICS } from "@/lib/site-analytics";
import { AnalyticsTags } from "@/components/AnalyticsTags";
import { AnalyticsNotice } from "@/components/AnalyticsNotice";
import { ANALYTICS_CHOICE_SCRIPT, holderOf } from "@/lib/analytics-notice";
import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { FooterLine } from "@/components/FooterLine";
import "./globals.css";

const spaceGrotesk = Space_Grotesk({
  variable: "--font-space-grotesk",
  subsets: ["latin"],
  weight: ["500", "600", "700"],
});

const notoSans = Noto_Sans({
  variable: "--font-noto-sans",
  subsets: ["latin"],
  weight: ["400", "500", "600"],
});

export const metadata: Metadata = {
  metadataBase: new URL("https://typedstandards.org"),
  title: {
    default: "Typed Standards",
    template: "%s · Typed Standards",
  },
  description:
    "A standard for verifiable, signed record packages — and an independent verifier you can run yourself, in your own browser.",
  openGraph: {
    title: "Typed Standards",
    description:
      "A standard for verifiable, signed record packages — and an independent verifier you can run yourself.",
    type: "website",
    url: "https://typedstandards.org",
  },
  twitter: {
    card: "summary_large_image",
    title: "Typed Standards",
    description:
      "A standard for verifiable, signed record packages — and an independent verifier you can run yourself.",
  },
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    // The analytics script sets attributes on <html> before hydration (IMPL TS-143).
    <html lang="en" suppressHydrationWarning>
      <body className={`${spaceGrotesk.variable} ${notoSans.variable} font-sans`}>
        <div className="flex min-h-dvh flex-col">
          <header className="border-b border-border">
            <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-6 py-4">
              <Link
                href="/"
                className="font-display text-lg font-semibold tracking-tight"
              >
                Typed<span className="text-accent">Standards</span>
              </Link>
              <nav className="flex flex-wrap items-center justify-end gap-x-6 gap-y-1 text-sm">
                <Link href="/verify" className="hover:text-accent">
                  Verify
                </Link>
                <Link href="/badge" className="hover:text-accent">
                  Badge
                </Link>
                <Link href="/examples" className="hover:text-accent">
                  Examples
                </Link>
                <Link href="/publishers" className="hover:text-accent">
                  Publishers
                </Link>
                <Link href="/roadmap" className="hover:text-accent">
                  Roadmap
                </Link>
                <a
                  href="https://github.com/npstorey/typedstandards"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-muted hover:text-accent"
                >
                  GitHub
                </a>
                <a
                  href={EXPRESS_INTEREST_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-muted hover:text-accent"
                >
                  Contact
                </a>
              </nav>
            </div>
          </header>

          <main className="flex-1">
            {SITE_ANALYTICS && (
              <AnalyticsNotice holder={holderOf(SITE_ANALYTICS)} />
            )}
            {children}
          </main>

          <footer className="border-t border-border">
            <div className="mx-auto flex max-w-5xl flex-col items-center gap-2 px-6 py-8 text-center text-sm text-muted">
              <FooterLine lookupCount={SITE_LOOKUP_COUNT} />
              <p className="text-xs">
                By{" "}
                <a
                  href="https://nathanstorey.com"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-accent"
                >
                  Nathan Storey
                </a>{" "}
                · Personal project · Not affiliated with any employer.
                {SPONSOR_LINE && (
                  <>
                    {" "}
                    {SPONSOR_LINE.prefix}
                    <a
                      href={SPONSOR_LINE.linkHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="hover:text-accent"
                    >
                      {SPONSOR_LINE.linkText}
                    </a>
                    {SPONSOR_LINE.suffix}
                  </>
                )}
              </p>
              <p className="text-xs">
                <Link href="/privacy" className="hover:text-accent">
                  Privacy
                </Link>
                {/* "Usage" only where this site counts (typedstandards#188, W0-07);
                    without the count, the line as it was. */}
                {SITE_LOOKUP_COUNT ? (
                  <>
                    {" · "}
                    <Link href="/usage" className="hover:text-accent">
                      Usage
                    </Link>
                    {" · "}
                  </>
                ) : (
                  " · "
                )}
                {/* Entry point reads from EXPRESS_INTEREST_URL — swap the
                    constant in src/lib/site-config.ts to re-route every
                    contact link. */}
                <a
                  href={EXPRESS_INTEREST_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-accent"
                >
                  Contact
                </a>
              </p>
            </div>
          </footer>
        </div>
        {/* The analytics notice's memory and place, after the page so it sees every
            control, before the tag whose loader and send gate call it (IMPL TS-143).
            The hint, which React places in <head>, holds the first render until the
            parser has passed the element it names, so a page that arrives in pieces is
            never painted before the notice is placed (IMPL TS-143b, typedstandards#85
            7264226452). Browsers release it once that element exists, before its end
            tag, so it names the element after this script: the tag's initializer. */}
        {SITE_ANALYTICS && (
          <>
            <link rel="expect" href="#plausible-init" blocking="render" />
            <script id="analytics-choice" dangerouslySetInnerHTML={{ __html: ANALYTICS_CHOICE_SCRIPT }} />
          </>
        )}
        {/* Nothing unless both analytics variables are set (typedstandards#85). */}
        <AnalyticsTags config={SITE_ANALYTICS} />
      </body>
    </html>
  );
}
