# Contributing

Bug reports, false alarms and new rules are welcome. For security problems, use [SECURITY.md](SECURITY.md) instead of a public issue.

## Setup

You need Node.js 22, 23 or 24 and pnpm 10.33.4.

```sh
pnpm install --frozen-lockfile
pnpm check
```

`pnpm check` runs lint, format check, typecheck, tests and the check for a stale plugin bundle.

## Layout

- `cli`: the command line tool, the only package that gets published
- `packages/contracts`: shared schemas
- `packages/rules`: rule names, severities and texts
- `packages/scanner-core`: detection and scoring
- `packages/report`: Markdown and SARIF output
- `packages/mcp`: the optional connection to the hosted service
- `plugin`: the plugin for Claude Code and Codex, with a generated copy of the tool
- `fixtures`: synthetic test projects

## Add a rule

1. Add the metadata with English and German texts in `packages/rules/src/repository-rules.ts`. Rule ids are never reused.
2. Add the detection in `packages/scanner-core/src/first-party-repository-adapter.ts`. It must read files as text and must never run them.
3. Add the rule with its version to `FULL_RULE_FACTORS` in `packages/scanner-core/src/readiness-assessment.ts`.
4. Add its digest to `packages/report/src/rule-metadata-archive.ts`. A test checks that every rule has one.
5. Add one vulnerable and one secure fixture. Use a stack in `fixtures/repository-matrix` and update both `manifest.json` files. The vulnerable one must trigger the rule. The secure one must show the correct solution and trigger nothing.
6. Add unit tests in `packages/scanner-core/test/first-party-repository-adapter.test.ts`, including code that looks similar but is fine.

Secrets in fixtures must be invented. Never use a real key, not even an expired one.

A changed rule gets a new version. Do not change the meaning of an existing version.

## Change the tool

The plugin contains a built copy of the tool. After a change to the source, run this and commit the result:

```sh
pnpm plugin:build
```

CI fails if the copy is stale. Before a release, also run `pnpm pack:smoke`. It installs the packed tool in a temporary directory and scans a fixture.

If you add a dependency that ends up in the bundle, its license text is added to `THIRD_PARTY_NOTICES.txt` by the build. The build stops when a text is missing.

`pnpm audit` reports GHSA-6cpc-mj5c-m9rq for `cli`. This is a false match: the advisory is about an unrelated npm package with the same name as our `cli` folder.

## License

Contributions are licensed under Apache-2.0, as described in section 5 of the [license](LICENSE).
