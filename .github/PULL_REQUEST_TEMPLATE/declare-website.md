This pull request adds one website to the publisher index on typedstandards.org. Read what declaring makes public before you confirm.

### What declaring makes public

1. Your website is listed on the Publishers page of typedstandards.org, and in the machine-readable file of the same list. It is listed under the display name your declaration gives, with the day you were listed and the day of the latest check.
2. The listing links to your website, and to your records list and your policies when your declaration gives their https addresses. typedstandards.org links to them. It does not crawl or copy your records.
3. The number of lookups of your records on the typedstandards.org verifier is published beside your listing. It covers the last 30 days, and the time since the day you were listed. Lookups from before that day are not published. The list is alphabetical, never ordered by count.
4. Your website's origin is written in a public file of the typedstandards repository. The repository's history keeps it even after you withdraw or it is removed from the file.
5. The pull request, the account that opens it, and the report of the check on that pull request are public in the typedstandards repository. So are the name and email address in its commit. All of it stays public after a withdrawal.

Declaring gives your records nothing in the verifier, which does not read the index. The “Known publisher” label is a separate step that typedstandards.org decides.

You can withdraw at any time; Withdrawing, below, gives the steps. Withdrawing takes your listing and your published count off the Publishers page and the machine-readable file. It does not take your origin out of the repository's history, and it does not remove the pull request or copies others made.

### Withdrawing

At the next daily check, your website leaves the Publishers page and the machine-readable file, and your published count leaves with them. A withdrawn website stays off the list even when it cannot be reached.

Your origin stays in the repository's file until a pull request removes it, and in its history after that. typedstandards.org cannot remove copies others made of the Publishers page, the machine-readable file or the repository. Those copies may still hold your name and count.

The pull request that added your website stays public in the typedstandards repository. So do the account that opened it, the name and email address in its commit, and the report of the check on that pull request.

After you withdraw, lookups of your records are still counted. They are published only inside typedstandards.org's monthly total across all websites, as for any website that is not listed.

The steps, withdrawal and the removal rule are at https://typedstandards.org/publishers/declare.

- [ ] I understand what stays public in the typedstandards repository after a withdrawal. They are this website's origin, this pull request, the account that opens it, and the name and email address in its commit. I understand that copies others made are not removed.
- [ ] I act for this website. Its signed declaration names this index, https://typedstandards.org, and its declaration file is served at the declaration's address on the website.
- [ ] This pull request adds one entry: the website's origin, with no path and no date.
- [ ] My commit is signed off (`git commit -s`).

The check reads the website's signed declaration, not this pull request, as its request to be listed. A website is listed only if its own declaration names this index, whoever opens the pull request.
