# Vybentis CLI

Vybentis checks a web app project on your own machine before you launch it. It looks for problems that are common in quickly built apps: committed keys, open database rules, payments that can be faked and AI calls without a cost limit. Every finding names the file and the line.

This repository contains the command line tool and a plugin for Claude Code and Codex.

[Deutsche Version](README.de.md)

## What it checks

| Area                                                                                                                                   | Rules                                                    | Highest severity |
| -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ---------------- |
| Private keys, Stripe keys, source control tokens, AI provider keys, Supabase service role keys and Firebase admin accounts in the code | `SEC_SECRET_004`, `_007`, `_008`, `_009`, `_010`, `_011` | critical         |
| Server secrets in variables that end up in the browser, such as `NEXT_PUBLIC_` or `VITE_`                                              | `SEC_SECRET_019`                                         | critical         |
| Firebase rules that let anyone read or write                                                                                           | `SEC_FIREBASE_001`                                       | critical         |
| Supabase tables without row level security, policies that are always true, unsafe `security definer` functions                         | `SEC_RLS_003`, `_004`, `_010`, `_017`                    | high             |
| Stripe webhooks without a signature check                                                                                              | `PAY_WEBHOOK_001`                                        | critical         |
| Prices taken from the browser                                                                                                          | `PAY_PRICE_001`                                          | critical         |
| AI calls without an output limit                                                                                                       | `REL_AICOST_001`                                         | medium           |

Three optional programs add more checks when they are installed: Gitleaks (`SEC_SECRET_001`), OSV Scanner for known vulnerable dependencies (`DEP_VULN_001`) and Opengrep for static code patterns (`SEC_STATIC_001`).

## What it does not check

- It never opens your live website. SEO, accessibility, performance and AI readiness are not tested.
- It has no privacy or code quality rules.
- It does not see the rules that are really deployed in Supabase or Firebase, only the files in your project.
- It reads JavaScript, TypeScript, SQL, JSON, YAML, environment files and similar configuration files. Code in other languages, such as Python or PHP, is not checked by the built in rules.
- It does not test logins, business logic or attacks.

A local scan is therefore always partial, and the report says which parts were not checked. No findings means that these rules found nothing. It does not mean that your app is secure.

## Quick start

The package is **not published on npm yet**. You need Node.js 22, 23 or 24 and a copy of this repository. The finished tool is already included, so there is nothing to build:

```sh
git clone https://github.com/Core-Industry/vybentis-cli.git
node vybentis-cli/plugin/scripts/vybentis.mjs scan "/path/to/your/project" --local --allow-partial
```

If you want a `vybentis` command, build and install the package yourself. This needs pnpm:

```sh
cd vybentis-cli
pnpm install --frozen-lockfile
cd cli
pnpm pack
npm install --global ./vybentis-cli-0.1.0.tgz
```

Then use it in any project:

```sh
vybentis scan . --local --allow-partial
vybentis scan . --local --allow-partial --format sarif --output vybentis.sarif
vybentis doctor
```

Formats are `human`, `json`, `jsonl`, `markdown` and `sarif`. Add `--locale de` for German.

## Plugin for Claude Code and Codex

The plugin contains the finished tool. It needs Node.js, but no account and no npm package.

Claude Code:

```sh
claude plugin marketplace add Core-Industry/vybentis-cli
claude plugin install vybentis@vybentis
```

Codex:

```sh
codex plugin marketplace add Core-Industry/vybentis-cli
codex plugin add vybentis@vybentis
```

Start a new session in your project and ask for a Vybentis scan. The plugin has two skills:

- **scan** checks the project, explains what blocks a launch and says what was not checked. It does not change files.
- **fix** repairs findings one at a time and scans again after each change. Secrets stay with you: it names file and line, and you remove and replace the value.

## Exit codes

| Code | Meaning                                                                                        |
| ---- | ---------------------------------------------------------------------------------------------- |
| 0    | No finding at or above the limit                                                               |
| 1    | At least one finding at or above the limit, which is `high` by default                         |
| 2    | Wrong usage or invalid configuration                                                           |
| 5    | A scanner failed, or `doctor` found a missing or different program                             |
| 6    | The scan is partial and `--allow-partial` is missing, or a required category was not completed |

Because a local scan is always partial, a scan without `--allow-partial` ends with code 6.

## Configuration

`vybentis init` creates a `.vybentis.yml` with an empty `repository.include` list. As without a configuration file, the built-in repository scan considers supported text files throughout the project, except ignored folders such as `node_modules`, `.next` and `dist`. Set a non-empty include list if you want to restrict this scan. Existing configuration files are not changed by `init`.

```yaml
version: 1
repository:
  exclude:
    - dist/**
exclude_rules: []
policy:
  fail_on: high
```

All options are in [the schema](specs/vybentis-config.schema.json). Be careful with projects from other people: their `.vybentis.yml` can switch off rules or skip files.

## Privacy

- Your code stays on your machine. The tool does not upload it.
- There is no telemetry and no account.
- Values of detected secrets are removed from reports.
- Reports contain the name of the project folder and file paths inside it, but not the full path on your computer.
- If OSV Scanner is installed, it sends package names and versions to the OSV service to look up known vulnerabilities. The built in checks work offline.
- If Gitleaks is installed, it writes a temporary report file into the scanned project. The tool deletes it after the scan.

If you use the plugin, your coding agent reads findings and code like in any other session. The privacy terms of that agent apply.

## Optional programs

Vybentis does not contain or install these programs. `vybentis doctor` shows which ones it finds. It expects exactly these versions:

| Program     | Version | License    |
| ----------- | ------- | ---------- |
| Gitleaks    | 8.30.0  | MIT        |
| OSV Scanner | 2.5.1   | Apache-2.0 |
| Opengrep    | 1.27.1  | LGPL-2.1   |

If a program is missing or has a different version, a scan does not run it. The report gives the reason and marks the security category as incomplete. Version `0.0.0` in a report means that the program is missing or its version is unknown.

Vybentis looks for these programs only in absolute `PATH` directories outside the scanned project, including the Git repository around it. It has been tested on macOS. Windows is untested.

## Optional: connect the hosted service

The hosted service at [vybentis.dev](https://vybentis.dev) is a separate product. It is not part of this repository and not covered by its license. You do not need it for local scans.

If you have an account and an access token, `vybentis mcp serve` gives a coding agent access to your hosted projects. The plugin never turns this on by itself. The command reads three environment variables:

| Variable                   | Value                       |
| -------------------------- | --------------------------- |
| `VYBENTIS_API_URL`         | `https://api.vybentis.dev`  |
| `VYBENTIS_ACCESS_TOKEN`    | Your access token           |
| `VYBENTIS_ORGANIZATION_ID` | The ID of your organization |

Keep the token in a secret manager. Do not put it in a file that you commit. In this mode the tool talks to the hosted service. The address must use `https`. Plain `http` is accepted only for your own computer.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule. Please report security problems as described in [SECURITY.md](SECURITY.md).

## License and credit

Created by Isam Al-Ani. Vybentis is a Core Industry product.

The code is licensed under [Apache-2.0](LICENSE). The Vybentis name and logo are not covered by the license, see section 6. Bundled third party code is listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
