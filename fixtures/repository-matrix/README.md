# Repository fixture matrix

This directory contains ten intentionally small, static repository snapshots. They model five common stacks in one vulnerable and one secure form.

| Stack | Vulnerable focus | Secure control |
|---|---|---|
| Lovable plus Supabase | Public server secret, open RLS, unsigned Stripe webhook, client controlled price, unbounded AI request | Public client configuration only, owner scoped RLS, signed webhook, trusted price, bounded AI request |
| Next.js plus Supabase | Public server secret, table without RLS, unsafe security definer function, unsigned Stripe webhook, client controlled price, unbounded AI request | Server only secret references, RLS in the migration, fixed search path, signed webhook, trusted price, bounded AI request |
| Next.js plus Firebase | Public admin configuration, globally open Firestore rules, unsigned Stripe webhook, client controlled price, unbounded AI request | Server only admin configuration, owner scoped Firestore rules, signed webhook, trusted price, bounded AI request |
| Replit Express | Public model credential, parsed unsigned Stripe webhook, client controlled price, unbounded AI request | Server only model credential reference, raw signed webhook, trusted price, bounded AI request |
| Static marketing site | Publicly prefixed signing secret | Nonsecret public analytics configuration |

Every variant has a `manifest.json` with machine readable expected findings and explicit expected nonfindings for two scanner paths:

1. `repository` is read as text and passed to the first party repository adapter.
2. `tool-results/osv.json` is a fixed OSV Scanner output passed through the real OSV result adapter.

The fixture test never installs dependencies, imports fixture source, starts a server, runs a package script, evaluates SQL or executes any fixture file. Synthetic credential shaped values are deliberately invalid and exist only to exercise deterministic classification and redaction.

The static OSV payloads prove adapter normalization and positive and negative dependency expectations without network or advisory database drift. They say nothing about the current external OSV database.

## Current rule boundaries

The matrix intentionally records the current deterministic scanner boundary instead of claiming broader coverage.

1. Secret coverage here proves public server credential prefixes through `SEC_SECRET_019`. Provider credential entropy, history and rotation coverage remains with Gitleaks and later repository history rules.
2. Supabase coverage currently proves unconditional policies, unsafe security definer search paths and tables created without RLS. Policy completeness, grants, storage, ownership semantics and cross tenant behavior still require additional static or connected platform rules.
3. Firebase coverage currently proves unconditional Firestore access. Storage Rules, Realtime Database Rules, auth only ownership gaps, App Check and deployed rule drift are not yet represented by first party findings.
4. Payment coverage proves a parsed unsigned Stripe webhook and client controlled unit amount. Timestamp windows, replay protection and event idempotency need additional deterministic rules.
5. AI cost coverage proves the presence or absence of an output token bound. Endpoint rate limits, per user budgets, provider timeouts and autonomous loop limits need additional deterministic rules.
6. Dependency coverage proves OSV result normalization and explicit clean output. Current advisory resolution, database freshness and reachability are not covered here.

Run the matrix with:

```sh
pnpm test packages/scanner-core/test/repository-fixture-matrix.test.ts
```
