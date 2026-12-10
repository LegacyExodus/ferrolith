# Security policy

Ferrolith is pre-alpha: nothing is released, so no version is supported yet. Reports against `main` are welcome.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue or discussion for a vulnerability that is not fixed yet.

Include:
- the crate and the commit;
- the smallest input that shows the problem (a file or a tree layout);
- what happens, and what you expected.

We acknowledge reports as soon as we can, and agree a fix and a disclosure date with you.

## What is in scope

Ferrolith reads untrusted repositories. In scope:
- an input that makes it crash or hang;
- an input that makes it use memory or time beyond its stated budgets;
- an input that makes it read outside the tree it scans (for example through a link);
- an input that makes it run code.

A wrong result, such as a finding that should not be there or one that is missing, is an accuracy bug: open a normal issue with the smallest input that shows it.
