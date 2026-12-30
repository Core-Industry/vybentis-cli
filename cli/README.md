# Vybentis CLI

Checks a web app project on your own machine before you launch it: committed keys, open Supabase and Firebase rules, Stripe webhooks without a signature check, prices taken from the browser and AI calls without an output limit. Every finding names the file and the line.

```sh
vybentis scan . --local --allow-partial
vybentis scan . --local --allow-partial --format sarif --output vybentis.sarif
vybentis doctor
```

Requires Node.js 22, 23 or 24. There is no telemetry, and your code is not uploaded. If OSV Scanner is installed, it sends package names and versions to the OSV service.

A local scan is always partial. It does not test the live website, SEO, accessibility, performance, privacy or code quality, and without `--allow-partial` it ends with exit code 6. No findings means that these rules found nothing. It does not mean that your app is secure.

Exit codes: 0 no finding at or above the limit, 1 findings at or above the limit, 2 wrong usage or configuration, 5 scanner failure, 6 partial scan without `--allow-partial` or a required category was not completed.

Gitleaks 8.30.0, OSV Scanner 2.5.1 and Opengrep 1.27.1 are optional separate programs. `vybentis doctor` shows which ones are found.

Created by Isam Al-Ani. Vybentis is a Core Industry product. Licensed under Apache-2.0. The Vybentis name and logo are not covered by the license. Third party licenses are in `THIRD_PARTY_NOTICES.txt`.
