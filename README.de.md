# Vybentis CLI

Vybentis prüft ein Web-App-Projekt auf deinem eigenen Rechner, bevor du es veröffentlichst. Es sucht nach Problemen, die in schnell gebauten Apps häufig sind: Schlüssel im Code, offene Datenbankregeln, fälschbare Zahlungen und KI-Aufrufe ohne Kostengrenze. Jeder Fund nennt Datei und Zeile.

Dieses Repository enthält das Kommandozeilenprogramm und ein Plugin für Claude Code und Codex.

[English version](README.md)

## Was geprüft wird

| Bereich                                                                                                                                                    | Regeln                                                   | Höchste Stufe |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ------------- |
| Private Schlüssel, Stripe-Schlüssel, Tokens für Git-Dienste, Schlüssel von KI-Anbietern, Supabase-Service-Role-Schlüssel und Firebase-Admin-Konten im Code | `SEC_SECRET_004`, `_007`, `_008`, `_009`, `_010`, `_011` | critical      |
| Server-Geheimnisse in Variablen, die im Browser landen, zum Beispiel `NEXT_PUBLIC_` oder `VITE_`                                                           | `SEC_SECRET_019`                                         | critical      |
| Firebase-Regeln, mit denen jeder lesen oder schreiben kann                                                                                                 | `SEC_FIREBASE_001`                                       | critical      |
| Supabase-Tabellen ohne Row Level Security, Policies, die immer wahr sind, unsichere `security definer`-Funktionen                                          | `SEC_RLS_003`, `_004`, `_010`, `_017`                    | high          |
| Stripe-Webhooks ohne Prüfung der Signatur                                                                                                                  | `PAY_WEBHOOK_001`                                        | critical      |
| Preise, die aus dem Browser übernommen werden                                                                                                              | `PAY_PRICE_001`                                          | critical      |
| KI-Aufrufe ohne Begrenzung der Ausgabe                                                                                                                     | `REL_AICOST_001`                                         | medium        |

Drei optionale Programme ergänzen weitere Prüfungen, wenn sie installiert sind: Gitleaks (`SEC_SECRET_001`), OSV Scanner für bekannte Schwachstellen in Abhängigkeiten (`DEP_VULN_001`) und Opengrep für Muster im Code (`SEC_STATIC_001`).

## Was nicht geprüft wird

- Deine laufende Website wird nie geöffnet. SEO, Barrierefreiheit, Geschwindigkeit und AI Readiness werden nicht getestet.
- Es gibt keine Regeln für Datenschutz oder Codequalität.
- Geprüft werden nur die Dateien im Projekt, nicht die Regeln, die in Supabase oder Firebase wirklich aktiv sind.
- Gelesen werden JavaScript, TypeScript, SQL, JSON, YAML, Umgebungsdateien und ähnliche Konfigurationsdateien. Code in anderen Sprachen, zum Beispiel Python oder PHP, prüfen die eingebauten Regeln nicht.
- Logins, Geschäftslogik und Angriffe werden nicht getestet.

Ein lokaler Scan ist deshalb immer unvollständig. Der Bericht nennt die Teile, die nicht geprüft wurden. Keine Funde bedeutet, dass diese Regeln nichts gefunden haben. Es bedeutet nicht, dass deine App sicher ist.

## Schnellstart

Das Paket ist **noch nicht auf npm veröffentlicht**. Du brauchst Node.js 22, 23 oder 24 und eine Kopie dieses Repositorys. Das fertige Programm liegt schon bei, du musst nichts bauen:

```sh
git clone https://github.com/Core-Industry/vybentis-cli.git
node vybentis-cli/plugin/scripts/vybentis.mjs scan "/pfad/zu/deinem/projekt" --local --allow-partial --locale de
```

Wenn du den Befehl `vybentis` haben möchtest, baue und installiere das Paket selbst. Dafür brauchst du pnpm:

```sh
cd vybentis-cli
pnpm install --frozen-lockfile
cd cli
pnpm pack
npm install --global ./vybentis-cli-0.1.0.tgz
```

Danach funktioniert er in jedem Projekt:

```sh
vybentis scan . --local --allow-partial --locale de
vybentis scan . --local --allow-partial --format sarif --output vybentis.sarif
vybentis doctor
```

Die Formate sind `human`, `json`, `jsonl`, `markdown` und `sarif`.

## Plugin für Claude Code und Codex

Das Plugin enthält das fertige Programm. Es braucht Node.js, aber kein Konto und kein npm-Paket.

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

Starte danach eine neue Sitzung in deinem Projekt und bitte um einen Vybentis-Scan. Das Plugin hat zwei Skills:

- **scan** prüft das Projekt, erklärt, was den Start blockiert, und sagt, was nicht geprüft wurde. Es ändert keine Dateien.
- **fix** behebt die Funde einzeln und scannt nach jeder Änderung neu. Schlüssel bleiben bei dir: Er nennt Datei und Zeile, entfernen und ersetzen musst du den Wert selbst.

## Exitcodes

| Code | Bedeutung                                                                                                       |
| ---- | --------------------------------------------------------------------------------------------------------------- |
| 0    | Kein Fund ab der eingestellten Stufe                                                                            |
| 1    | Mindestens ein Fund ab der eingestellten Stufe, standardmäßig `high`                                            |
| 2    | Falsche Verwendung oder ungültige Konfiguration                                                                 |
| 5    | Ein Scanner ist fehlgeschlagen, oder `doctor` hat ein fehlendes oder abweichendes Programm gefunden             |
| 6    | Der Scan ist unvollständig und `--allow-partial` fehlt, oder eine verlangte Kategorie wurde nicht abgeschlossen |

Weil ein lokaler Scan immer unvollständig ist, endet er ohne `--allow-partial` mit Code 6.

## Konfiguration

`vybentis init` legt eine `.vybentis.yml` mit einer leeren Liste `repository.include` an. Wie ohne Konfigurationsdatei berücksichtigt der integrierte Repository-Scan unterstützte Textdateien im ganzen Projekt, außer in ignorierten Ordnern wie `node_modules`, `.next` und `dist`. Mit einer nicht leeren Include-Liste kannst du diesen Scan einschränken. Bestehende Konfigurationsdateien werden durch `init` nicht geändert.

```yaml
version: 1
repository:
  exclude:
    - dist/**
exclude_rules: []
policy:
  fail_on: high
```

Alle Optionen stehen im [Schema](specs/vybentis-config.schema.json). Sei vorsichtig bei fremden Projekten: Deren `.vybentis.yml` kann Regeln abschalten oder Dateien überspringen.

## Datenschutz

- Dein Code bleibt auf deinem Rechner. Das Programm lädt ihn nicht hoch.
- Es gibt keine Telemetrie und kein Konto.
- Werte gefundener Geheimnisse werden aus Berichten entfernt.
- Berichte enthalten den Namen des Projektordners und Dateipfade darin, aber nicht den vollständigen Pfad auf deinem Rechner.
- Ist OSV Scanner installiert, sendet er Paketnamen und Versionen an den OSV-Dienst, um bekannte Schwachstellen nachzuschlagen. Die eingebauten Prüfungen laufen offline.
- Ist Gitleaks installiert, schreibt es vorübergehend eine Berichtsdatei in das gescannte Projekt. Das Programm löscht sie nach dem Scan.

Wenn du das Plugin nutzt, liest dein Coding-Agent Funde und Code wie in jeder anderen Sitzung. Es gelten die Datenschutzregeln dieses Agenten.

## Optionale Programme

Vybentis enthält und installiert diese Programme nicht. `vybentis doctor` zeigt, welche gefunden werden. Erwartet werden genau diese Versionen:

| Programm    | Version | Lizenz     |
| ----------- | ------- | ---------- |
| Gitleaks    | 8.30.0  | MIT        |
| OSV Scanner | 2.5.1   | Apache-2.0 |
| Opengrep    | 1.27.1  | LGPL-2.1   |

Fehlt ein Programm oder hat es eine andere Version, führt der Scan es nicht aus. Der Bericht nennt den Grund und markiert die Kategorie Sicherheit als unvollständig. Version `0.0.0` in einem Bericht bedeutet, dass das Programm fehlt oder seine Version unbekannt ist.

Vybentis sucht diese Programme nur in absoluten `PATH`-Verzeichnissen außerhalb des gescannten Projekts und des Git-Repositorys, zu dem es gehört. Getestet wurde auf macOS. Windows ist ungetestet.

## Optional: mit dem gehosteten Dienst verbinden

Der gehostete Dienst unter [vybentis.dev](https://vybentis.dev) ist ein eigenes Produkt. Er ist nicht Teil dieses Repositorys und fällt nicht unter dessen Lizenz. Für lokale Scans brauchst du ihn nicht.

Mit einem Konto und einem Zugriffstoken gibt `vybentis mcp serve` einem Coding-Agent Zugriff auf deine gehosteten Projekte. Das Plugin schaltet das nie von selbst ein. Der Befehl liest drei Umgebungsvariablen:

| Variable                   | Wert                       |
| -------------------------- | -------------------------- |
| `VYBENTIS_API_URL`         | `https://api.vybentis.dev` |
| `VYBENTIS_ACCESS_TOKEN`    | Dein Zugriffstoken         |
| `VYBENTIS_ORGANIZATION_ID` | Die ID deiner Organisation |

Bewahre das Token in einem Passwort- oder Secret-Manager auf. Schreibe es nicht in eine Datei, die du committest. In diesem Modus spricht das Programm mit dem gehosteten Dienst. Die Adresse muss `https` verwenden. Einfaches `http` ist nur für den eigenen Rechner erlaubt.

## Mitmachen und Sicherheit

In [CONTRIBUTING.md](CONTRIBUTING.md) steht auf Englisch, wie du eine Regel ergänzt. Sicherheitsprobleme meldest du bitte wie in [SECURITY.md](SECURITY.md) beschrieben.

## Lizenz und Urheber

Entwickelt von Isam Al-Ani. Vybentis ist ein Produkt von Core Industry.

Der Code steht unter [Apache-2.0](LICENSE). Name und Logo von Vybentis sind nicht von der Lizenz umfasst, siehe Abschnitt 6. Enthaltener Code von Dritten steht in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
