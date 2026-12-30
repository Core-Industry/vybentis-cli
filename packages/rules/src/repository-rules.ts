import {
  ruleMetadataSchema,
  type Category,
  type Confidence,
  type RuleMetadata,
  type Severity
} from "@vybentis/contracts";

function repositoryRule(input: {
  id: string;
  version?: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  en: string;
  de: string;
  impactEn: string;
  impactDe: string;
  remediationEn: string;
  remediationDe: string;
  standards: string[];
  evidenceKinds?: readonly string[];
}): RuleMetadata {
  return ruleMetadataSchema.parse({
    id: input.id,
    version: input.version ?? "1.0.0",
    category: input.category,
    severity: input.severity,
    defaultConfidence: input.confidence,
    scopes: ["repository"],
    title: { en: input.en, de: input.de },
    description: { en: input.en, de: input.de },
    impact: { en: input.impactEn, de: input.impactDe },
    remediation: { en: input.remediationEn, de: input.remediationDe },
    verification: [
      {
        en: "Rescan the repository and verify that this exact rule no longer produces evidence.",
        de: "Prüfen Sie das Repository erneut und bestätigen Sie, dass diese Regel keine Evidenz mehr erzeugt."
      }
    ],
    standards: input.standards,
    evidenceKinds: input.evidenceKinds ?? ["repository_source"]
  });
}

const secretRemediationEn =
  "Revoke and rotate the credential, remove it from source, and load it only from a protected server secret store.";
const secretRemediationDe =
  "Widerrufen und rotieren Sie den Zugang, entfernen Sie ihn aus dem Quellcode und laden Sie ihn nur aus einem geschützten serverseitigen Secret Store.";

export const repositoryRules = {
  detectedSecret: repositoryRule({
    id: "SEC_SECRET_001",
    category: "security",
    severity: "critical",
    confidence: "high",
    en: "Gitleaks detected a credential pattern in the current snapshot",
    de: "Gitleaks hat ein Zugangsmuster im aktuellen Snapshot erkannt",
    impactEn:
      "If the detected pattern is a valid credential, every party with snapshot access can use its remaining provider permissions until the credential is revoked.",
    impactDe:
      "Wenn das erkannte Muster ein gültiger Zugang ist, kann jede Partei mit Zugriff auf den Snapshot dessen verbleibende Providerberechtigungen bis zum Widerruf nutzen.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798", "OWASP ASVS 5.0 V14"],
    evidenceKinds: ["repository_tool_result"]
  }),
  privateKey: repositoryRule({
    id: "SEC_SECRET_004",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Private key material is committed to the repository",
    de: "Privates Schlüsselmaterial ist im Repository enthalten",
    impactEn:
      "Every party with repository access can copy the observed private key material and, if a deployed trust relationship still accepts it, impersonate its signer or exercise its cryptographic role.",
    impactDe:
      "Jede Partei mit Repository Zugriff kann das beobachtete private Schlüsselmaterial kopieren und dessen Signaturidentität oder kryptografische Funktion nutzen, falls eine produktive Vertrauensbeziehung den Schlüssel noch akzeptiert.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798", "OWASP ASVS 5.0 V14"]
  }),
  stripeSecret: repositoryRule({
    id: "SEC_SECRET_007",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Stripe secret or restricted key is committed",
    de: "Stripe Secret oder Restricted Key ist enthalten",
    impactEn:
      "If the observed key is still valid, every party with repository access can call Stripe APIs with its permissions and potentially read or change payment resources.",
    impactDe:
      "Wenn der beobachtete Schlüssel noch gültig ist, kann jede Partei mit Repository Zugriff Stripe APIs mit dessen Berechtigungen aufrufen und möglicherweise Zahlungsressourcen lesen oder verändern.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798"]
  }),
  githubToken: repositoryRule({
    id: "SEC_SECRET_008",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Source control access token is committed",
    de: "Zugriffstoken für die Quellcodeverwaltung ist enthalten",
    impactEn:
      "If the observed token is still valid, every party with repository access can reuse it against source control resources allowed by its scopes.",
    impactDe:
      "Wenn das beobachtete Token noch gültig ist, kann jede Partei mit Repository Zugriff es für die durch seine Scopes erlaubten Quellcode Ressourcen wiederverwenden.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798"]
  }),
  modelKey: repositoryRule({
    id: "SEC_SECRET_009",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Model provider API key is committed",
    de: "API Schlüssel eines Modellanbieters ist enthalten",
    impactEn:
      "If the observed key is still valid, every party with repository access can submit provider requests charged to it and access its granted model or project capabilities.",
    impactDe:
      "Wenn der beobachtete Schlüssel noch gültig ist, kann jede Partei mit Repository Zugriff kostenpflichtige Provideranfragen darüber senden und dessen freigegebene Modell oder Projektfunktionen nutzen.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798", "OWASP LLM02:2025"]
  }),
  supabaseServiceRole: repositoryRule({
    id: "SEC_SECRET_010",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Supabase service role credential is committed",
    de: "Supabase Service Role Zugang ist enthalten",
    impactEn:
      "If the observed service role credential is still valid, every party with repository access can use it to bypass Row Level Security and exercise its privileged Supabase data access.",
    impactDe:
      "Wenn der beobachtete Service Role Zugang noch gültig ist, kann jede Partei mit Repository Zugriff damit Row Level Security umgehen und dessen privilegierten Supabase Datenzugriff nutzen.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798", "OWASP ASVS 5.0 V14"]
  }),
  firebaseServiceAccount: repositoryRule({
    id: "SEC_SECRET_011",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Firebase Admin service account is committed",
    de: "Firebase Admin Service Account ist enthalten",
    impactEn:
      "If the observed service account credential is still valid, every party with repository access can authenticate as that account and use its Firebase or Google Cloud permissions outside client Security Rules.",
    impactDe:
      "Wenn der beobachtete Service Account Zugang noch gültig ist, kann jede Partei mit Repository Zugriff sich als dieses Konto authentifizieren und dessen Firebase oder Google Cloud Berechtigungen außerhalb clientseitiger Security Rules nutzen.",
    remediationEn: secretRemediationEn,
    remediationDe: secretRemediationDe,
    standards: ["CWE-798"]
  }),
  publicServerSecret: repositoryRule({
    id: "SEC_SECRET_019",
    version: "1.1.0",
    category: "security",
    severity: "critical",
    confidence: "high",
    en: "Server credential uses a public client environment prefix",
    de: "Serverzugang verwendet einen öffentlichen Client Präfix",
    impactEn:
      "The observed public environment assignment can cause the build tool to embed the server credential in client assets retrievable by every application visitor.",
    impactDe:
      "Die beobachtete öffentliche Umgebungszuweisung kann dazu führen, dass das Build Werkzeug den Serverzugang in Client Assets einbettet, die jeder Anwendungsbesucher abrufen kann.",
    remediationEn:
      "Remove the public prefix, rotate any exposed credential, and access it only behind a server authorization boundary.",
    remediationDe:
      "Entfernen Sie den öffentlichen Präfix, rotieren Sie offengelegte Zugänge und verwenden Sie diese nur hinter einer serverseitigen Autorisierungsgrenze.",
    standards: ["CWE-200", "CWE-798"],
    evidenceKinds: ["repository_env_assignment", "repository_source"]
  }),
  unrestrictedUsing: repositoryRule({
    id: "SEC_RLS_003",
    category: "security",
    severity: "high",
    confidence: "confirmed",
    en: "Row Level Security policy permits every row with USING true",
    de: "Row Level Security Policy erlaubt mit USING true jede Zeile",
    impactEn:
      "Every database role covered by the observed policy can select or target every row for the operations to which that policy applies, without an owner or tenant predicate.",
    impactDe:
      "Jede von der beobachteten Policy erfasste Datenbankrolle kann bei den zugehörigen Operationen jede Zeile auswählen oder adressieren, ohne Eigentümer oder Mandantenprüfung.",
    remediationEn:
      "Replace the unconditional policy with an authenticated owner or tenant predicate and add negative policy tests.",
    remediationDe:
      "Ersetzen Sie die unbeschränkte Policy durch eine authentifizierte Eigentümer oder Mandantenprüfung und ergänzen Sie negative Policy Tests.",
    standards: ["CWE-862", "OWASP ASVS 5.0 V8"]
  }),
  unrestrictedCheck: repositoryRule({
    id: "SEC_RLS_004",
    category: "security",
    severity: "high",
    confidence: "confirmed",
    en: "Row Level Security write policy permits every value",
    de: "Row Level Security Schreibpolicy erlaubt jeden Wert",
    impactEn:
      "Every database role covered by the observed write policy can create or change rows without the policy constraining the new owner or tenant values.",
    impactDe:
      "Jede von der beobachteten Schreibpolicy erfasste Datenbankrolle kann Zeilen anlegen oder ändern, ohne dass die Policy neue Eigentümer oder Mandantenwerte begrenzt.",
    remediationEn:
      "Replace WITH CHECK true with an authenticated owner or tenant predicate and test cross tenant writes.",
    remediationDe:
      "Ersetzen Sie WITH CHECK true durch eine authentifizierte Eigentümer oder Mandantenprüfung und testen Sie mandantenübergreifende Schreibzugriffe.",
    standards: ["CWE-862", "OWASP ASVS 5.0 V8"]
  }),
  definerSearchPath: repositoryRule({
    id: "SEC_RLS_010",
    category: "security",
    severity: "high",
    confidence: "high",
    en: "Security definer function has no fixed search path",
    de: "Security Definer Funktion besitzt keinen festen Search Path",
    impactEn:
      "Unqualified objects used by the observed privileged function can resolve through a mutable search path, allowing a conflicting object to run with the function owner's rights where an attacker can influence that path.",
    impactDe:
      "Nicht schemaqualifizierte Objekte der beobachteten privilegierten Funktion können über einen veränderlichen Search Path aufgelöst werden. Wo ein Angreifer diesen Pfad beeinflussen kann, kann dadurch ein kollidierendes Objekt mit den Rechten des Funktionseigentümers ausgeführt werden.",
    remediationEn:
      "Set an empty fixed search_path and schema qualify every referenced object in the function.",
    remediationDe:
      "Setzen Sie einen leeren festen search_path und qualifizieren Sie jedes referenzierte Objekt mit seinem Schema.",
    standards: ["CWE-426"]
  }),
  migrationRls: repositoryRule({
    id: "SEC_RLS_017",
    category: "security",
    severity: "high",
    confidence: "high",
    en: "Supabase migration creates an exposed table without enabling RLS",
    de: "Supabase Migration erstellt eine exponierte Tabelle ohne aktivierte RLS",
    impactEn:
      "If the table created by the observed migration is reachable through Data API grants, row access has no Row Level Security boundary to separate users or tenants.",
    impactDe:
      "Wenn die durch die beobachtete Migration erstellte Tabelle über Data API Grants erreichbar ist, besitzt der Zeilenzugriff keine Row Level Security Grenze zur Trennung von Nutzern oder Mandanten.",
    remediationEn:
      "Enable and force RLS in the same migration, add least privilege policies, and add policy tests.",
    remediationDe:
      "Aktivieren und erzwingen Sie RLS in derselben Migration, ergänzen Sie minimal berechtigte Policies und Policy Tests.",
    standards: ["CWE-862", "OWASP ASVS 5.0 V8"]
  }),
  firebaseOpen: repositoryRule({
    id: "SEC_FIREBASE_001",
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    en: "Firebase rules allow unrestricted reads or writes",
    de: "Firebase Regeln erlauben unbeschränkte Lese oder Schreibzugriffe",
    impactEn:
      "Any client covered by the observed unconditional rule can read or change the governed Firebase paths without an authentication, owner or tenant condition.",
    impactDe:
      "Jeder von der beobachteten unbeschränkten Regel erfasste Client kann die zugehörigen Firebase Pfade ohne Authentifizierungs, Eigentümer oder Mandantenbedingung lesen oder verändern.",
    remediationEn:
      "Replace the unconditional rule with authenticated ownership checks and add denied emulator test cases.",
    remediationDe:
      "Ersetzen Sie die unbeschränkte Regel durch authentifizierte Eigentümerprüfungen und ergänzen Sie abgelehnte Emulator Testfälle.",
    standards: ["CWE-862", "OWASP ASVS 5.0 V8"]
  }),
  stripeWebhook: repositoryRule({
    id: "PAY_WEBHOOK_001",
    category: "security",
    severity: "critical",
    confidence: "high",
    en: "Stripe webhook handler does not verify the raw signed event",
    de: "Stripe Webhook Handler verifiziert das rohe signierte Event nicht",
    impactEn:
      "The observed handler can process an event without proving that Stripe signed the exact raw payload, so a crafted request may reach payment or entitlement state changes.",
    impactDe:
      "Der beobachtete Handler kann ein Event verarbeiten, ohne zu belegen, dass Stripe genau den rohen Payload signiert hat. Eine manipulierte Anfrage kann dadurch Zahlungs oder Berechtigungsänderungen erreichen.",
    remediationEn:
      "Verify Stripe signature and timestamp against the raw request body before parsing or changing state, then enforce event idempotency.",
    remediationDe:
      "Verifizieren Sie Stripe Signatur und Zeitstempel gegen den rohen Request Body, bevor Sie Daten parsen oder Zustand ändern, und erzwingen Sie Event Idempotenz.",
    standards: ["CWE-345", "OWASP ASVS 5.0 V13"]
  }),
  clientPrice: repositoryRule({
    id: "PAY_PRICE_001",
    category: "security",
    severity: "critical",
    confidence: "high",
    en: "Payment amount appears to come from client input",
    de: "Zahlungsbetrag scheint aus Client Eingaben zu stammen",
    impactEn:
      "The observed flow may let a requester choose the amount or currency used to create a payment instead of binding the charge to a server controlled product price.",
    impactDe:
      "Der beobachtete Ablauf kann einem Anfragenden erlauben, Betrag oder Währung einer Zahlung selbst zu wählen, statt die Belastung an einen serverseitig kontrollierten Produktpreis zu binden.",
    remediationEn:
      "Resolve a trusted product identifier to a server controlled amount and verify amount and currency again in the signed webhook.",
    remediationDe:
      "Lösen Sie eine vertrauenswürdige Produkt ID serverseitig zu einem kontrollierten Betrag auf und prüfen Sie Betrag und Währung erneut im signierten Webhook.",
    standards: ["CWE-602", "OWASP ASVS 5.0 V13"]
  }),
  aiBudget: repositoryRule({
    id: "REL_AICOST_001",
    category: "reliability",
    severity: "medium",
    confidence: "medium",
    en: "Model request has no visible output or token budget",
    de: "Modellanfrage besitzt kein erkennbares Ausgabe oder Tokenbudget",
    impactEn:
      "Repeated or adversarial requests through the observed call path can consume provider tokens, cost and worker time without the visible code enforcing a per request output ceiling.",
    impactDe:
      "Wiederholte oder missbräuchliche Anfragen über den beobachteten Aufrufpfad können Provider Tokens, Kosten und Workerzeit verbrauchen, ohne dass der sichtbare Code ein Ausgabelimit pro Anfrage erzwingt.",
    remediationEn:
      "Set a bounded output token limit, provider timeout, per user usage cap, and rate limit for the endpoint.",
    remediationDe:
      "Setzen Sie ein begrenztes Ausgabetokenlimit, Provider Timeout, Nutzungslimit pro Benutzer und Rate Limit für den Endpunkt.",
    standards: ["OWASP LLM10:2025", "CWE-770"]
  }),
  vulnerableDependency: repositoryRule({
    id: "DEP_VULN_001",
    category: "security",
    severity: "high",
    confidence: "confirmed",
    en: "A locked dependency has a known vulnerability",
    de: "Eine festgeschriebene Abhängigkeit besitzt eine bekannte Schwachstelle",
    impactEn:
      "The observed lockfile selects a version covered by a published vulnerability record; actual application impact depends on whether the affected package behavior is reachable in the deployed path.",
    impactDe:
      "Der beobachtete Lockfile wählt eine Version, die von einer veröffentlichten Schwachstellenmeldung erfasst wird. Die tatsächliche Anwendungsauswirkung hängt davon ab, ob das betroffene Paketverhalten im ausgelieferten Pfad erreichbar ist.",
    remediationEn:
      "Upgrade to a fixed compatible version, run the test suite, and rescan the resulting lockfile.",
    remediationDe:
      "Aktualisieren Sie auf eine behobene kompatible Version, führen Sie die Tests aus und prüfen Sie den entstandenen Lockfile erneut.",
    standards: ["CWE-1104", "OWASP A06:2021"],
    evidenceKinds: [
      "repository_tool_result",
      "dependency_coordinate",
      "vulnerability_identifier",
      "vulnerability_cvss",
      "vulnerability_epss",
      "vulnerability_cisa_kev",
      "vulnerability_public_reachability",
      "vulnerability_evidence_quality"
    ]
  }),
  staticAnalysis: repositoryRule({
    id: "SEC_STATIC_001",
    category: "security",
    severity: "high",
    confidence: "high",
    en: "Static analysis detected a security sensitive code pattern",
    de: "Statische Analyse hat ein sicherheitsrelevantes Codemuster erkannt",
    impactEn:
      "The reported source location uses an operation associated with the named weakness; if untrusted data reaches the observed path, that operation can produce the behavior described by the engine evidence.",
    impactDe:
      "Die gemeldete Quellcodeposition verwendet eine mit der genannten Schwäche verbundene Operation. Wenn nicht vertrauenswürdige Daten den beobachteten Pfad erreichen, kann diese Operation das in der Engine Evidenz beschriebene Verhalten auslösen.",
    remediationEn:
      "Replace the reported unsafe operation with the allowlisted or parameterized alternative described by the evidence and add a regression test.",
    remediationDe:
      "Ersetzen Sie die gemeldete unsichere Operation durch die in der Evidenz beschriebene allowlistbasierte oder parametrisierte Alternative und ergänzen Sie einen Regressionstest.",
    standards: ["OWASP ASVS 5.0 V5", "CWE-78"],
    evidenceKinds: ["repository_tool_result"]
  })
} as const;
