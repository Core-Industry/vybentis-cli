# Test fixtures

Everything in this directory is synthetic. Keys, tokens and passwords in the vulnerable fixtures were made up for tests. They never belonged to a real account and do not work anywhere.

The code in `vulnerable` directories is insecure on purpose. Do not copy it and do not deploy it. Tests only read these files as text and never run them.

- `secure/repository-security` and `vulnerable/repository-security` are the small end to end pair used by the CLI tests.
- `repository-matrix` contains five common stacks, each in a secure and a vulnerable form with expected results.

The first party scanner skips paths that match `fixtures/**/vulnerable/`. To scan a vulnerable fixture by hand, copy it to a different place first.
