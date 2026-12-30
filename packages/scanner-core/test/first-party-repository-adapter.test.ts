import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";

import type { ScanFile } from "../src/index.js";
import { describe, expect, it } from "vitest";

import {
  evaluateLaunchGate,
  normalizeFinding,
  scanFirstPartyRepository
} from "../src/index.js";

async function fixture(kind: "secure" | "vulnerable"): Promise<ScanFile[]> {
  const root = resolve(
    import.meta.dirname,
    `../../../fixtures/${kind}/repository-security`
  );
  const visit = async (directory: string): Promise<ScanFile[]> => {
    const entries = await readdir(directory, { withFileTypes: true });
    return (
      await Promise.all(
        entries.map(async (entry) => {
          const absolute = resolve(directory, entry.name);
          return entry.isDirectory()
            ? visit(absolute)
            : [
                {
                  path: absolute.slice(root.length + 1),
                  content: await readFile(absolute, "utf8")
                }
              ];
        })
      )
    ).flat();
  };
  return visit(root);
}

describe("first party repository rules", () => {
  it("detects a private key but does not flag its own detection pattern", async () => {
    const detectorPath = resolve(
      import.meta.dirname,
      "../src/first-party-repository-adapter.ts"
    );
    const marker = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/service-account.json",
          content: JSON.stringify({
            type: "service_account",
            private_key: `${marker}\\nfixtureonlybase64data1234567890\\n-----END PRIVATE KEY-----`
          })
        },
        {
          path: "src/first-party-repository-adapter.ts",
          content: await readFile(detectorPath, "utf8")
        }
      ],
      observedAt: "2026-08-23T20:00:00.000Z"
    });
    const keyLocations = result.findings
      .filter((finding) => finding.ruleId === "SEC_SECRET_004")
      .flatMap((finding) => finding.evidence.map((item) => item.location));
    expect(keyLocations).toEqual(["src/service-account.json:1"]);
  });

  it("finds deterministic Supabase, Firebase, payment, AI and secret evidence", async () => {
    const files = await fixture("vulnerable");
    const result = await scanFirstPartyRepository({
      files,
      observedAt: "2026-08-23T20:00:00.000Z"
    });
    const ruleIds = new Set(result.findings.map((finding) => finding.ruleId));

    expect(ruleIds).toEqual(
      new Set([
        "SEC_SECRET_007",
        "SEC_SECRET_010",
        "SEC_SECRET_019",
        "SEC_RLS_003",
        "SEC_RLS_010",
        "SEC_RLS_017",
        "SEC_FIREBASE_001",
        "PAY_WEBHOOK_001",
        "PAY_PRICE_001",
        "REL_AICOST_001"
      ])
    );
    expect(JSON.stringify(result.findings)).not.toContain(
      "sk_test_fixturevalue1234567890" // gitleaks:allow synthetic redaction assertion
    );
    expect(
      result.findings.find((finding) => finding.ruleId === "SEC_SECRET_010")
        ?.evidence[0]
    ).toMatchObject({ excerpt: "[redacted]" });
  });

  it("does not turn secure examples into findings", async () => {
    const result = await scanFirstPartyRepository({
      files: await fixture("secure"),
      observedAt: "2026-08-23T20:00:00.000Z"
    });
    expect(result.coverage).toBe("completed");
    expect(result.findings).toEqual([]);
  });

  it("excludes intentionally vulnerable fixture paths from a production repository scan", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "fixtures/vulnerable/repository-security/checkout.ts",
          content:
            "stripe.checkout.sessions.create({ unit_amount: body.amount });"
        },
        {
          path: "fixtures/repository-matrix/demo/vulnerable/repository/webhook.ts",
          content:
            "export async function stripeWebhook(request: Request) { return request.json(); }"
        },
        {
          path: "src/vulnerable/real-checkout.ts",
          content: `
            export async function checkout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({
                unit_amount: payload.amount
              });
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z",
      limits: { maxFiles: 1 }
    });

    expect(result.coverage).toBe("completed");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: "PAY_PRICE_001",
      evidence: [{ assetIdentity: "src/vulnerable/real-checkout.ts" }]
    });
  });

  it("checks each security definer function against its own search path", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/002_mixed_functions.sql",
          content: `
            create function public.safe_owner_notes()
            returns setof public.notes
            language sql
            security definer
            set search_path = ''
            as $$ select * from public.notes $$;

            create function public.unsafe_owner_notes()
            returns setof public.notes
            language sql
            security definer
            as $$ select * from public.notes $$;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    const findings = result.findings.filter(
      (finding) => finding.ruleId === "SEC_RLS_010"
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence[0]?.location).toMatch(
      /002_mixed_functions\.sql:12$/
    );
  });

  it("does not accept commented SQL as RLS or search path protection", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/003_commented_guards.sql",
          content: `
            create table public.secrets (id uuid primary key);
            -- alter table public.secrets enable row level security;

            create function public.unsafe_owner_secrets()
            returns setof public.secrets
            language sql
            security definer
            -- set search_path = ''
            as $$ select * from public.secrets $$;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(result.findings.map(({ ruleId }) => ruleId)).toEqual(
      expect.arrayContaining(["SEC_RLS_010", "SEC_RLS_017"])
    );
  });

  it("checks each Stripe webhook handler instead of trusting file global text", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe-webhook.ts",
          content: `
            export async function safeWebhook(request: Request) {
              const rawBody = await request.text();
              return stripe.webhooks.constructEvent(rawBody, "signature", "secret");
            }

            export function safeExpressWebhook(req: { body: string }) {
              return stripe.webhooks.constructEvent(req.body, "signature", "secret");
            }

            export async function unsafeWebhook(request: Request) {
              // TODO: stripe.webhooks.constructEvent(await request.text());
              stripe.webhooks.constructEvent("unrelated", "signature", "secret");
              const event = JSON.parse(await request.text());
              await grantEntitlement(event);
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    const findings = result.findings.filter(
      ({ ruleId }) => ruleId === "PAY_WEBHOOK_001"
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence[0]?.location).toMatch(
      /stripe-webhook\.ts:14$/
    );
  });

  it("tracks cloned, aliased and destructured Stripe request bodies", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe-webhook-aliases.ts",
          content: `
            export async function cloned(request: Request) {
              return grantEntitlement(await request.clone().json());
            }

            export async function aliased(request: Request) {
              const payloadRequest = request;
              return grantEntitlement(await payloadRequest.json());
            }

            export async function destructured(req: { body: unknown }) {
              const { body: event } = req;
              return grantEntitlement(event);
            }

            export async function namedParameter(stripeRequest: Request) {
              return grantEntitlement(await stripeRequest.json());
            }

            export async function typedAlias(request: Request) {
              const payloadRequest: Request = request;
              return grantEntitlement(await payloadRequest.json());
            }

            export async function nextHandler(incoming: NextRequest) {
              return grantEntitlement(await incoming.json());
            }

            export async function fastifyHandler(incoming: FastifyRequest) {
              return grantEntitlement(await incoming.json());
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      new Set(
        result.findings
          .filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
          .map((finding) => finding.evidence[0]?.location)
      )
    ).toEqual(
      new Set([
        "src/stripe-webhook-aliases.ts:3",
        "src/stripe-webhook-aliases.ts:8",
        "src/stripe-webhook-aliases.ts:12",
        "src/stripe-webhook-aliases.ts:17",
        "src/stripe-webhook-aliases.ts:22",
        "src/stripe-webhook-aliases.ts:26",
        "src/stripe-webhook-aliases.ts:30"
      ])
    );
  });

  it("detects typed Hono JSON parsing before Stripe verification", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe-webhook-hono.ts",
          content: `
            export async function handler(c: Context) {
              const event = await c.req.json<Stripe.Event>();
              return grantEntitlement(event);
            }

            export async function validated(c: Context) {
              const event = c.req.valid("json");
              return grantEntitlement(event);
            }

            export async function plainType(incoming: Request) {
              const event = await incoming.json();
              return grantEntitlement(event);
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
    ).toHaveLength(3);
  });

  it("recognizes Stripe event handlers without a webhook filename", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "app/api/stripe/route.ts",
          content: `
            export async function POST(request: Request) {
              const event = await request.json();
              switch (event.type) {
                case "checkout.session.completed":
                  await fulfillOrder(event);
                  break;
                case "customer.subscription.updated":
                  await syncSubscription(event);
              }
            }
          `
        },
        {
          path: "app/api/payments/stripe-hook/route.ts",
          content: `
            export async function POST(incoming: Request) {
              const event = await incoming.json();
              return grantEntitlement(event);
            }
          `
        },
        {
          path: "app/api/payments/stripe/route.ts",
          content: `
            export async function POST(request: Request) {
              const payload = await request.json();
              if (payload.type === "invoice.paid") {
                await syncInvoice(payload);
              }
            }
          `
        },
        {
          path: "app/api/stripe/checkout/route.ts",
          content: `
            export async function POST(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ metadata: payload });
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      new Set(
        result.findings
          .filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
          .map((finding) => finding.evidence[0]?.assetIdentity)
      )
    ).toEqual(
      new Set([
        "app/api/stripe/route.ts",
        "app/api/payments/stripe-hook/route.ts",
        "app/api/payments/stripe/route.ts"
      ])
    );
  });

  it("detects NestJS body decorators in Stripe webhook and price handlers", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe.controller.ts",
          content: `
            @Controller("stripe")
            export class StripeController {
              @Post("webhook")
              async handle(@Body(new ValidationPipe()) event: Stripe.Event) {
                stripe.webhooks.constructEvent(testRaw, testSig, secret);
                switch (event.type) {
                  case "checkout.session.completed":
                    await fulfillOrder(event);
                }
              }

              @Post("customer-note")
              async saveNote(@Body() note: CustomerNote) {
                return persistNote(note);
              }
            }
          `
        },
        {
          path: "src/checkout.controller.ts",
          content: `
            @Controller("checkout")
            export class CheckoutController {
              @Post()
              async checkout(@Body(new ValidationPipe()) dto: CheckoutDto) {
                return stripe.checkout.sessions.create({
                  line_items: [{ price_data: { unit_amount: dto.amount } }]
                });
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
    ).toHaveLength(1);
    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(1);
  });

  it("does not inherit NestJS webhook semantics across controller methods", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe.controller.ts",
          content: `
            @Controller("stripe")
            export class StripeController {
              @Post("webhook")
              async webhook(@Req() req: Request) {
                const event: Stripe.Event = stripe.webhooks.constructEvent(
                  req.rawBody,
                  req.headers["stripe-signature"],
                  process.env.STRIPE_WEBHOOK_SECRET
                );
                return fulfillOrder(event);
              }

              @Post("portal")
              async portal(@Body() dto: PortalDto) {
                return stripe.billingPortal.sessions.create({
                  customer: dto.customerId
                });
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
    ).toHaveLength(0);
  });

  it("tracks destructured NestJS bodies without inheriting another provider handler", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe.controller.ts",
          content: `
            @Controller("stripe")
            export class StripeEventsController {
              @Post("webhook")
              async handle(@Body() { type, data }: Stripe.Event) {
                if (type === "checkout.session.completed") {
                  return fulfillOrder(data.object);
                }
              }

              @Post("untyped-webhook")
              async untyped(@Body() payload: unknown) {
                if (payload.type === "checkout.session.completed") {
                  return fulfillOrder(payload);
                }
              }

              @Post("bracket-webhook")
              async bracket(@Body() payload: unknown) {
                if (payload["type"] === "checkout.session.completed") {
                  return fulfillOrder(payload);
                }
              }

              @Post("destructured-untyped")
              async destructuredUntyped(@Body() { type, data }: unknown) {
                if (type === "checkout.session.completed") {
                  return fulfillOrder(data.object);
                }
              }

              @Post("destructured-alias")
              async destructuredAlias(
                @Body() { type: eventType, data }: unknown
              ) {
                if (eventType === "checkout.session.completed") {
                  return fulfillOrder(data.object);
                }
              }
            }
          `
        },
        {
          path: "src/checkout.controller.ts",
          content: `
            @Controller("checkout")
            export class CheckoutController {
              @Post()
              async checkout(@Body() { amount }: CheckoutDto) {
                return stripe.checkout.sessions.create({
                  line_items: [{ price_data: { unit_amount: amount } }]
                });
              }
            }
          `
        },
        {
          path: "src/webhooks.controller.ts",
          content: `
            @Controller("webhooks")
            export class WebhooksController {
              @Post("stripe")
              async stripe(@Req() request: Request) {
                const event: Stripe.Event = stripe.webhooks.constructEvent(
                  request.rawBody,
                  request.headers["stripe-signature"],
                  process.env.STRIPE_WEBHOOK_SECRET
                );
                return fulfillOrder(event);
              }

              @Post("github")
              async github(@Body() event: GitHubEvent) {
                if (event.type === "push") return syncRepository(event);
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
    ).toHaveLength(5);
    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(1);
  });

  it("treats generic methods and typed arrows as bounded payment handler scopes", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/generic-stripe.controller.ts",
          content: `
            @Controller("stripe")
            export class GenericStripeController {
              @Post("webhook")
              async webhook<T extends Stripe.Event>(
                @Body() event: T
              ): Promise<void> {
                await fulfillOrder(event);
              }

              @Post("checkout")
              async checkout<T extends CheckoutDto>(
                @Body() dto: T
              ): Promise<Stripe.Checkout.Session> {
                return stripe.checkout.sessions.create({
                  line_items: [{
                    price_data: { unit_amount_decimal: dto.amount }
                  }]
                });
              }

              @Post("nested")
              async nested<T extends CheckoutDto>(
                @Body() dto: T
              ): Promise<Result<{ session: Stripe.Checkout.Session }>> {
                return stripe.checkout.sessions.create({
                  currency: dto.currency
                });
              }
            }
          `
        },
        {
          path: "src/typed-checkout-arrow.ts",
          content: `
            export const checkoutFactory = (
              request: Request
            ): ((value: string) => Promise<Response>) => {
              const payload = await request.json();
              stripe.checkout.sessions.create({
                line_items: payload.line_items
              });
              return async () => new Response(null);
            };
          `
        },
        {
          path: "app/api/stripe/route.ts",
          content: `
            export const POST = async (
              request: Request
            ): Promise<Response> => {
              const payload = await request.json();
              if (payload["type"] === "checkout.session.completed") {
                await fulfillOrder(payload);
              }
              return new Response(null);
            };
          `
        },
        {
          path: "app/api/checkout/route.ts",
          content: `
            export const POST = async (
              request: Request
            ): Promise<Response> => {
              const payload = await request.json();
              await stripe.checkout.sessions.create({
                currency: payload.currency
              });
              return new Response(null);
            };
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
    ).toHaveLength(2);
    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(4);
  });

  it("requires handler local Stripe webhook semantics across Nest, Next and Express routes", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe.controller.ts",
          content: `
            @Controller("stripe")
            export class StripeController {
              @Post("webhook")
              async webhook(@Body() payload: unknown) {
                return fulfillOrder(payload);
              }

              @Post("portal")
              async portal(@Body() payload: unknown) {
                if (payload.type === "opened") return savePortal(payload);
              }
            }
          `
        },
        {
          path: "src/webhooks.controller.ts",
          content: `
            @Controller("webhooks")
            export class WebhooksController {
              @Post("stripe")
              async stripe(@Body() payload: unknown) {
                return fulfillOrder(payload);
              }

              @Post("github")
              async github(@Body() payload: unknown) {
                if (payload.type === "push") return syncRepository(payload);
              }
            }
          `
        },
        {
          path: "src/payments.controller.ts",
          content: `
            @Controller("stripe")
            export class PaymentsController {
              @Post("webhook")
              async receive(@Body() payload: unknown) {
                return fulfillOrder(payload);
              }
            }
          `
        },
        {
          path: "src/incoming.controller.ts",
          content: `
            @Controller("webhooks")
            export class IncomingController {
              @Post("stripe")
              async receive(@Body() payload: unknown) {
                return fulfillOrder(payload);
              }
            }

            @Controller("github")
            export class UnrelatedController {
              @Post("webhook")
              async receive(@Body() payload: unknown) {
                return syncRepository(payload);
              }
            }
          `
        },
        {
          path: "src/routes.ts",
          content: `
            router.post("/stripe-webhook", async (
              incoming: Request
            ): Promise<void> => {
              const payload = await incoming.json();
              await fulfillOrder(payload);
            });

            router.post("/github-webhook", async (incoming: Request) => {
              const payload = await incoming.json();
              await syncRepository(payload);
            });

            router.post("/stripe-webhook", namedHandler);
            async function namedHandler(incoming: Request) {
              const payload = await incoming.json();
              await fulfillOrder(payload);
            }
          `
        },
        {
          path: "app/api/stripe/route.ts",
          content: `
            export async function POST(request: Request) {
              const data = await request.json();
              if (data["type"] === "invoice.paid") await syncInvoice(data);
            }
          `
        },
        {
          path: "app/api/stripe/checkout/route.ts",
          content: `
            export async function POST(request: Request) {
              const data = await request.json();
              return stripe.checkout.sessions.create({ metadata: data });
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings
        .filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
        .map((finding) => finding.evidence[0]?.assetIdentity)
    ).toEqual([
      "src/stripe.controller.ts",
      "src/webhooks.controller.ts",
      "src/payments.controller.ts",
      "src/incoming.controller.ts",
      "src/routes.ts",
      "src/routes.ts",
      "app/api/stripe/route.ts"
    ]);
  });

  it("binds verification order to the same exact raw Stripe body", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/stripe-webhook-ordering.ts",
          content: `
            export async function safe(request: Request) {
              const raw = await request.clone().text();
              stripe.webhooks.constructEvent(raw, signature, secret);
              const event = await request.json();
              return fulfillOrder(event);
            }

            export async function safeParsed(request: Request) {
              const raw = await request.text();
              stripe.webhooks.constructEvent(raw, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function safeClient(request: Request) {
              const raw = await request.text();
              stripeClient.webhooks.constructEvent(raw, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export class SafeController {
              async safe(request: Request) {
                const raw = await request.text();
                this.stripe.webhooks.constructEvent(raw, signature, secret);
                const event = JSON.parse(raw);
                return fulfillOrder(event);
              }
            }

            export async function unrelatedVerifier(request: Request) {
              const raw = await request.text();
              analytics.constructEvent(raw);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function fakeStripeVerifier(request: Request) {
              const fakeStripe = {
                webhooks: { constructEvent() { return true; } }
              };
              const raw = await request.text();
              fakeStripe.webhooks.constructEvent(raw);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function shadowedStripeVerifier(request: Request) {
              const stripe = {
                webhooks: { constructEvent() { return true; } }
              };
              const raw = await request.text();
              stripe.webhooks.constructEvent(raw);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function shadowedStripeClientVerifier(
              request: Request
            ) {
              const stripeClient = {
                webhooks: { constructEvent() { return true; } }
              };
              const raw = await request.text();
              stripeClient.webhooks.constructEvent(raw);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function localStripeSdk(request: Request) {
              const stripe = new Stripe(secret);
              const raw = await request.text();
              stripe.webhooks.constructEvent(raw, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function localStripeClientSdk(request: Request) {
              const stripeClient = new Stripe(secret);
              const raw = await request.text();
              stripeClient.webhooks.constructEvent(raw, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function swallowedVerifier(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch {}
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function terminalCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch {
                return new Response(null, { status: 400 });
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function rethrowingCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch (error) {
                throw error;
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function loggedTerminalCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch (error) {
                console.error(error);
                return new Response(null, { status: 400 });
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function loggedRethrowingCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch (error) {
                console.error(error);
                throw error;
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function asiTerminalCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch (error) {
                console.error(error)
                return new Response(null, { status: 400 })
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function asiRethrowingCatch(request: Request) {
              const raw = await request.text();
              try {
                stripe.webhooks.constructEvent(raw, signature, secret);
              } catch (error) {
                console.error(error)
                throw error
              }
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export async function late(request: Request) {
              const raw = await request.text();
              const event = JSON.parse(raw);
              stripe.webhooks.constructEvent(raw, signature, secret);
              return fulfillOrder(event);
            }

            export async function unrelated(
              primary: Request,
              secondary: Request
            ) {
              const primaryRaw = await primary.text();
              const secondaryRaw = await secondary.text();
              stripe.webhooks.constructEvent(secondaryRaw, signature, secret);
              const event = JSON.parse(primaryRaw);
              return fulfillOrder(event);
            }

            export async function transformed(request: Request) {
              const raw = await request.text();
              const normalized = raw.trim();
              stripe.webhooks.constructEvent(normalized, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }

            export function stateBeforeVerification(req: Request) {
              const event = req.body;
              fulfillOrder(event);
              stripe.webhooks.constructEvent(req.body, signature, secret);
            }
          `
        },
        {
          path: "src/module-shadow-stripe-webhook.ts",
          content: `
            const stripe = {
              webhooks: { constructEvent() { return true; } }
            };
            export async function webhook(request: Request) {
              const raw = await request.text();
              stripe.webhooks.constructEvent(raw);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }
          `
        },
        {
          path: "src/module-sdk-stripe-webhook.ts",
          content: `
            const stripe = new Stripe(secret);
            export async function webhook(request: Request) {
              const raw = await request.text();
              stripe.webhooks.constructEvent(raw, signature, secret);
              const event = JSON.parse(raw);
              return fulfillOrder(event);
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings
        .filter(({ ruleId }) => ruleId === "PAY_WEBHOOK_001")
        .map((finding) => finding.evidence[0]?.location)
    ).toHaveLength(10);
  });

  it("recognizes public tables through search path and quoted identifiers", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/004_public_identifier_forms.sql",
          content: `
            set search_path = public;
            create table search_path_table (id uuid primary key);
            create table "public"."quoted_table" (id uuid primary key);

            create table "public"."protected_table" (id uuid primary key);
            alter table "public"."protected_table" enable row level security;

            set search_path = private;
            create table internal_table (id uuid primary key);
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("tracks RLS state in migration statement order and across table lifecycles", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/006_rls_lifecycle.sql",
          content: `
            alter table if exists public.pre_enabled enable row level security;
            create table if not exists public.pre_enabled (id uuid primary key);

            create table public.recreated (id uuid primary key);
            alter table public.recreated enable row level security;
            drop table public.recreated;
            create table public.recreated (id uuid primary key);

            create table public.disabled (id uuid primary key);
            alter table public.disabled enable row level security;
            alter table public.disabled disable row level security;

            create table public.protected (id uuid primary key);
            alter table public.protected enable row level security;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(3);
  });

  it("keeps renamed table incarnations separate from recreated names", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/007_rls_rename_lifecycle.sql",
          content: `
            create table public.accounts (id uuid primary key);
            alter table public.accounts rename to accounts_legacy;
            create table public.accounts (id uuid primary key);
            alter table public.accounts enable row level security;

            create table public.safe_source (id uuid primary key);
            alter table public.safe_source enable row level security;
            alter table public.safe_source rename to safe_archive;

            create table public."QuotedSource" (id uuid primary key);
            alter table public."QuotedSource" rename to "QuotedArchive";
            create table public."QuotedSource" (id uuid primary key);
            alter table public."QuotedSource" enable row level security;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("tracks ordered search paths, transaction-local settings and rollbacks", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/008_search_path_transactions.sql",
          content: `
            create schema if not exists private;
            set search_path = private, public;
            create table internal_only (id uuid primary key);

            reset search_path;
            begin;
            set local search_path = private;
            create table committed_private (id uuid primary key);
            commit;
            create table exposed_after_commit (id uuid primary key);

            begin;
            set local search_path = private;
            create table rolled_back_private (id uuid primary key);
            rollback;
            create table exposed_after_rollback (id uuid primary key);

            set session search_path = private;
            begin;
            commit;
            create table session_private (id uuid primary key);
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("restores RLS state through savepoints and preserves released guards", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/010_savepoint_rls.sql",
          content: `
            begin;
            create table public.unsafe_after_rollback (id bigint primary key);
            savepoint before_enable;
            alter table public.unsafe_after_rollback enable row level security;
            rollback to savepoint before_enable;
            commit;

            begin;
            create table public.unsafe_quoted_savepoint (id bigint primary key);
            savepoint "BeforeEnable";
            alter table public.unsafe_quoted_savepoint enable row level security;
            rollback work to "BeforeEnable";
            commit;

            begin;
            create table public.safe_after_release (id bigint primary key);
            savepoint before_safe_enable;
            alter table public.safe_after_release enable row level security;
            release savepoint before_safe_enable;
            commit;

            begin;
            create table public.safe_nested (id bigint primary key);
            savepoint outer_guard;
            alter table public.safe_nested enable row level security;
            savepoint inner_guard;
            rollback to outer_guard;
            alter table public.safe_nested enable row level security;
            commit;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("starts a new transaction snapshot for commit and rollback and chain", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/011_transaction_chain.sql",
          content: `
            set session search_path = private;
            begin;
            commit and chain;
            set local search_path = public;
            create table unsafe_after_commit_chain (id bigint primary key);
            commit;

            set session search_path = private;
            begin;
            rollback and chain;
            set local search_path = public;
            create table unsafe_after_rollback_chain (id bigint primary key);
            commit;

            set session search_path = private;
            begin;
            commit and no chain;
            set local search_path = public;
            create table safe_without_chain (id bigint primary key);

            set session search_path = private;
            begin;
            abort and chain;
            set local search_path = public;
            create table unsafe_after_abort_chain (id bigint primary key);
            commit;

            begin;
            create table public.rolled_back_by_abort (id bigint primary key);
            abort and chain;
            commit;
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(3);
  });

  it("skips explicitly absent search path schemas but respects created and renamed schemas", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/012_schema_lifecycle_search_path.sql",
          content: `
            drop schema if exists definitely_missing cascade;
            set search_path = definitely_missing, public;
            create table unsafe_fallback (id bigint primary key);

            create schema definitely_present;
            set search_path = definitely_present, public;
            create table safe_present (id bigint primary key);

            alter schema definitely_present rename to renamed_present;
            set search_path = renamed_present, public;
            create table safe_renamed (id bigint primary key);

            create schema restored_schema;
            drop schema restored_schema cascade;
            create schema restored_schema;
            set search_path = restored_schema, public;
            create table safe_restored (id bigint primary key);

            create schema gone;
            drop schema first_missing, gone cascade;
            set search_path = gone, public;
            create table unsafe_after_multi_drop (id bigint primary key);

            drop schema if exists tenant_owner cascade;
            create schema authorization tenant_owner;
            set search_path = tenant_owner, public;
            create table safe_authorization_schema (id bigint primary key);
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("tracks schema moves and every relation in a drop list", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/009_schema_moves_and_drops.sql",
          content: `
            create schema if not exists private;
            create table private.to_expose (id uuid primary key);
            alter table private.to_expose set schema public;

            create table private.safe_to_expose (id uuid primary key);
            alter table private.safe_to_expose set schema public;
            alter table public.safe_to_expose enable row level security;

            create table public.to_archive (id uuid primary key);
            alter table public.to_archive set schema private;

            create table public.drop_first (id uuid primary key);
            create table public.drop_second (id uuid primary key);
            drop table public.drop_first, public.drop_second;

            create table "private"."QuotedMove" (id uuid primary key);
            alter table "private"."QuotedMove" set schema "public";
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_RLS_017")
    ).toHaveLength(2);
  });

  it("scopes payment and model safeguards to the function that makes the call", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/provider-routes.ts",
          content: `
            export async function trustedCheckout() {
              return stripe.checkout.sessions.create({ unit_amount: 1900 });
            }

            export async function unsafeCheckout(body: { amount: number }) {
              return stripe.checkout.sessions.create({ unit_amount: body.amount });
            }

            export async function payloadCheckout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ unit_amount: payload.amount });
            }

            export async function destructuredCheckout(request: Request) {
              const { amount } = await request.clone().json();
              return stripe.checkout.sessions.create({ unit_amount: amount });
            }

            export async function shorthandCheckout(request: Request) {
              const { unit_amount } = await request.json();
              return stripe.checkout.sessions.create({ price_data: { unit_amount } });
            }

            export async function quotedCheckout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ price_data: { "unit_amount": payload.amount } });
            }

            export async function convertedCheckout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ unit_amount: Number(payload.amount) });
            }

            export async function roundedCheckout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ unit_amount: Math.round(payload.amount * 100) });
            }

            export async function unaryCheckout(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ unit_amount: +payload.amount });
            }

            export async function derivedCheckout(request: Request) {
              const payload = await request.json();
              const cents = Number(payload.amount);
              return stripe.checkout.sessions.create({ unit_amount: cents });
            }

            export async function nextCheckout(incoming: NextRequest) {
              const payload = await incoming.json();
              return stripe.checkout.sessions.create({ unit_amount: payload.amount });
            }

            export async function serverAction(formData: FormData) {
              const cents = Number(formData.get("amount"));
              return stripe.checkout.sessions.create({ unit_amount: cents });
            }

            export async function honoCheckout(c: Context) {
              const payload = await c.req.json<CheckoutBody>();
              return stripe.checkout.sessions.create({ unit_amount: payload.amount });
            }

            export async function formCheckout(request: Request) {
              const form = await request.formData();
              const cents = Number(form.get("amount"));
              return stripe.checkout.sessions.create({ unit_amount: cents });
            }

            export async function validatedCheckout(c: Context) {
              const payload = c.req.valid("json");
              return stripe.checkout.sessions.create({ unit_amount: payload.amount });
            }

            export async function plainRequestCheckout(incoming: Request) {
              const payload = await incoming.json();
              return stripe.checkout.sessions.create({ unit_amount: payload.amount });
            }

            export async function plainFormCheckout(incoming: FormData) {
              const cents = Number(incoming.get("amount"));
              return stripe.checkout.sessions.create({ unit_amount: cents });
            }

            export async function boundedModel() {
              return client.chat.completions.create({ max_tokens: 200 });
            }

            export async function unboundedModel() {
              // max_tokens: 200
              return client.chat.completions.create({ messages: [] });
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(16);
    expect(
      result.findings.filter(({ ruleId }) => ruleId === "REL_AICOST_001")
    ).toHaveLength(1);
  });

  it("keeps trusted local price data and catalog resolution untainted", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/trusted-checkout.ts",
          content: `
            export async function localCatalogCheckout() {
              const data = await db.priceCatalog.findUnique({
                where: { sku: "complete-scan" }
              });
              const input = { currency: "eur" };
              const body = { discount: "launch" };
              return stripe.checkout.sessions.create({
                line_items: [{ price: data.stripePriceId }],
                currency: input.currency,
                discounts: [{ coupon: body.discount }]
              });
            }

            export async function resolvedCheckout(request: Request) {
              const payload = await request.json();
              const product = await catalog.lookup(payload.productId);
              return stripe.checkout.sessions.create({
                line_items: [{ price: product.stripePriceId }]
              });
            }

            export async function prismaCheckout(request: Request) {
              const payload = await request.json();
              const product = await prisma.product.findUnique({
                where: { id: payload.productId }
              });
              return stripe.checkout.sessions.create({
                line_items: [{ price: product.stripePriceId }]
              });
            }

            export async function metadataOnly(request: Request) {
              const payload = await request.json();
              const product = await prisma.product.findUnique({
                where: { id: payload.productId }
              });
              return stripe.checkout.sessions.create({
                line_items: [{ price: product.stripePriceId }],
                metadata: { price: payload.displayedPrice }
              });
            }

            export async function metadataSpread(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({
                metadata: { ...payload },
                line_items: [{ price: TRUSTED_COMPLETE_SCAN_PRICE }]
              });
            }

            export async function trustedPaymentIntent() {
              return stripe.paymentIntents.create({
                amount: 1900,
                currency: "eur"
              });
            }

            export async function trustedCharge() {
              const plan = await db.priceCatalog.findUnique({
                where: { sku: "complete-scan" }
              });
              return stripe.charges.create({
                amount: plan.amount,
                currency: plan.currency
              });
            }

            const data = { currency: "eur" };
            stripe.checkout.sessions.create({ currency: data.currency });
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toEqual([]);
  });

  it("tracks multiline client derivations into every supported Checkout price sink", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/checkout-sinks.ts",
          content: `
            export async function decimal(request: Request) {
              const payload = await request.json();
              const decimalAmount = String(
                Number(payload.amount) *
                100
              );
              return stripe.checkout.sessions.create({
                unit_amount_decimal: decimalAmount
              });
            }

            export async function currency(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({
                currency: payload.currency
              });
            }

            export async function price(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({
                line_items: [{ price: payload.priceId }]
              });
            }

            export async function discounts(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({
                discounts: payload.discounts
              });
            }

            export async function directObject(request: Request) {
              const checkout = await request.json();
              return stripe.checkout.sessions.create(checkout);
            }

            export async function directLineItems(request: Request) {
              const payload = await request.formData();
              const line_items = payload.get("line_items");
              return stripe.checkout.sessions.create({ line_items });
            }

            export async function directDecoder(request: Request) {
              return stripe.checkout.sessions.create(await request.json());
            }

            export async function mixedResolver(request: Request) {
              const payload = await request.json();
              const params = {
                currency: payload.currency,
                product: await db.catalog.findUnique({
                  where: { id: payload.productId }
                })
              };
              return stripe.checkout.sessions.create(params);
            }

            export async function paymentIntent(request: Request) {
              const payload = await request.json();
              return stripe.paymentIntents.create({
                amount: payload.amount,
                currency: payload.currency
              });
            }

            export async function legacyCharge(request: Request) {
              const payload = await request.json();
              return stripe.charges.create({
                amount: payload.amount,
                currency: payload.currency
              });
            }

            export async function rootSpread(request: Request) {
              const payload = await request.json();
              return stripe.checkout.sessions.create({ ...payload });
            }

            function unrelatedLocal() {
              const body = { amount: 1900 };
              return body;
            }
            stripe.checkout.sessions.create({
              unit_amount: body.amount
            });
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(12);
  });

  it("propagates direct client arguments through one same file helper hop only", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/checkout-helper.ts",
          content: `
            function createSession(params: CheckoutParams) {
              return stripe.checkout.sessions.create(params);
            }

            function createLineItems(lineItems: LineItem[]) {
              return stripe.checkout.sessions.create({
                line_items: lineItems
              });
            }

            @Controller("checkout")
            export class CheckoutController {
              constructor(
                private readonly paymentService: PaymentService
              ) {}

              @Post()
              async create(@Body() dto: CheckoutDto) {
                return createSession(dto);
              }

              @Post("form")
              async form(request: Request) {
                const payload = await request.formData();
                return createLineItems(payload.get("line_items"));
              }

              @Post("trusted")
              async trusted(request: Request) {
                const payload = await request.json();
                return createSession(
                  await db.priceCatalog.findUnique({
                    where: { productId: payload.productId }
                  })
                );
              }

              @Post("constant")
              constant() {
                return createSession(TRUSTED_COMPLETE_SCAN_PRICE);
              }

              @Post("service")
              service(@Body() dto: CheckoutDto) {
                return this.paymentService.createSession(dto);
              }
            }

            class AuditService {
              create(data: unknown) {
                return writeAudit(data);
              }
            }

            class PaymentService {
              create(params: CheckoutParams) {
                return stripe.checkout.sessions.create(params);
              }

              createSession(params: CheckoutParams) {
                return stripe.checkout.sessions.create(params);
              }
            }

            @Controller("audit")
            class AuditController {
              constructor(private readonly auditService: AuditService) {}

              @Post()
              handle(@Body() dto: unknown) {
                return this.auditService.create(dto);
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "PAY_PRICE_001")
    ).toHaveLength(3);
  });

  it("ignores commented Firebase allow rules", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "firestore.rules",
          content: `
            rules_version = '2';
            service cloud.firestore {
              match /databases/{database}/documents {
                // allow read, write: if true;
                match /notes/{noteId} {
                  allow read: if request.auth != null;
                }
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(
      result.findings.filter(({ ruleId }) => ruleId === "SEC_FIREBASE_001")
    ).toEqual([]);
  });

  it("detects parenthesized unconditional SQL and Firebase policies", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/005_parenthesized_policies.sql",
          content: `
            create policy read_all on public.notes for select using ((true));
            create policy write_all on public.notes for insert with check (((true)));
          `
        },
        {
          path: "firestore.rules",
          content: `
            rules_version = '2';
            service cloud.firestore {
              match /databases/{database}/documents {
                match /notes/{noteId} {
                  allow read, write: if (true);
                }
              }
            }
          `
        }
      ],
      observedAt: "2026-08-24T08:00:00.000Z"
    });

    expect(result.findings.map(({ ruleId }) => ruleId)).toEqual(
      expect.arrayContaining(["SEC_RLS_003", "SEC_RLS_004", "SEC_FIREBASE_001"])
    );
  });

  it.each(["NEXT_PUBLIC_", "VITE_", "REACT_APP_"])(
    "ignores the public Firebase web API key but reports server secrets with %s",
    async (prefix) => {
      const names = [
        "FIREBASE_API_KEY",
        "FIREBASE_ADMIN_API_KEY",
        "FIREBASE_API_KEY_SECRET",
        "FIREBASE_PRIVATE_KEY",
        "STRIPE_SECRET_KEY",
        "OPENAI_API_KEY"
      ];
      const result = await scanFirstPartyRepository({
        files: [
          {
            path: ".env",
            content: names
              .map((name) => `${prefix}${name}=synthetic-fixture-value`)
              .join("\n")
          },
          {
            path: "src/config.ts",
            content: `export const ${prefix}FIREBASE_API_KEY = "synthetic-fixture-value";`
          }
        ],
        observedAt: "2026-08-23T20:00:00.000Z"
      });
      expect(
        result.findings.map(({ ruleId, evidence }) => [
          ruleId,
          evidence[0]?.location
        ])
      ).toEqual(
        [2, 3, 4, 5, 6].map((line) => ["SEC_SECRET_019", `.env:${line}`])
      );
    }
  );

  it("keeps the broader public prefix signal at review confidence", async () => {
    const observedAt = "2026-08-23T20:00:00.000Z";
    const content = await readFile(
      resolve(
        import.meta.dirname,
        "../../../fixtures/repository-matrix/static-marketing/vulnerable/repository/src/config.js"
      ),
      "utf8"
    );
    const result = await scanFirstPartyRepository({
      files: [{ path: "src/config.js", content }],
      observedAt
    });
    const rawFinding = result.findings.find(
      ({ ruleId }) => ruleId === "SEC_SECRET_019"
    );
    expect(rawFinding).toMatchObject({
      ruleVersion: "1.1.0",
      severity: "critical",
      confidence: "high"
    });
    expect(rawFinding).toBeDefined();
    if (!rawFinding) throw new Error("Expected SEC_SECRET_019 evidence.");

    const finding = normalizeFinding(rawFinding, {
      findingId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa41",
      scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa21",
      projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa11",
      observedAt
    });
    expect(
      evaluateLaunchGate(
        [finding],
        [{ category: "security", state: "completed" }]
      )
    ).toMatchObject({
      gate: "review",
      blockerRuleIds: [],
      reviewRuleIds: ["SEC_SECRET_019"]
    });
  });

  it("localizes customer facing finding text deterministically", async () => {
    const result = await scanFirstPartyRepository(
      {
        files: await fixture("vulnerable"),
        observedAt: "2026-08-23T20:00:00.000Z"
      },
      "de"
    );
    expect(result.findings[0]?.title).not.toMatch(/committed|repository/i);
  });

  it.each([
    ["OpenAI", `sk-proj-${"a".repeat(32)}`],
    ["SendGrid", `SG.${"A".repeat(22)}.${"B".repeat(43)}`],
    ["Slack bot", `xoxb-${"1".repeat(12)}-${"2".repeat(12)}-${"A".repeat(24)}`],
    ["npm", `npm_${"A".repeat(36)}`],
    ["Google AI", `AIza${"A".repeat(35)}`],
    ["Resend", `re_${"A".repeat(32)}`],
    ["GitLab", `glpat-${"A".repeat(24)}`],
    ["Hugging Face", `hf_${"A".repeat(34)}`],
    ["PyPI", `pypi-${"A".repeat(52)}`],
    ["Shopify", `shpat_${"a".repeat(32)}`],
    ["Twilio", `SK${"a".repeat(32)}`],
    ["Mailgun", `key-${"A".repeat(32)}`],
    [
      "Slack webhook",
      `https://hooks.slack.com/services/T${"A".repeat(10)}/B${"B".repeat(10)}/${"C".repeat(24)}`
    ],
    [
      "Discord webhook",
      `https://discord.com/api/webhooks/${"1".repeat(18)}/${"A".repeat(40)}`
    ]
  ])(
    "scrubs a synthetic %s secret from an unrelated same-line finding",
    async (_provider, secret) => {
      const result = await scanFirstPartyRepository({
        files: [
          {
            path: "src/ai.ts",
            content: `client.responses.create({ input, credential: "${secret}" });`
          }
        ],
        observedAt: "2026-08-23T20:00:00.000Z"
      });
      const aiFinding = result.findings.find(
        (finding) => finding.ruleId === "REL_AICOST_001"
      );
      expect(aiFinding).toBeDefined();
      expect(JSON.stringify(aiFinding)).not.toContain(secret);

      const normalized = normalizeFinding(aiFinding!, {
        findingId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa40",
        scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa20",
        projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa10",
        observedAt: "2026-08-23T20:00:00.000Z"
      });

      expect(JSON.stringify(normalized)).not.toContain(secret);
      expect(normalized).toMatchObject({
        ruleId: "REL_AICOST_001",
        evidence: [
          {
            kind: "repository_source",
            assetIdentity: "src/ai.ts",
            location: "src/ai.ts:1",
            stableLocation: "src/ai.ts:1",
            excerpt: expect.stringMatching(/^REL_AICOST_001: /),
            hash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/)
          }
        ],
        remediation: {
          verification: expect.arrayContaining([expect.any(String)])
        }
      });
    }
  );

  it("never serializes an unknown opaque credential from a non-secret source line", async () => {
    const opaqueCredential = `opaque.${"Z".repeat(48)}`;
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "src/ai.ts",
          content: `client.responses.create({ input, credential: "${opaqueCredential}" });`
        }
      ],
      observedAt: "2026-08-23T20:00:00.000Z"
    });
    const aiFinding = result.findings.find(
      (finding) => finding.ruleId === "REL_AICOST_001"
    );
    expect(aiFinding).toBeDefined();

    const normalized = normalizeFinding(aiFinding!, {
      findingId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa40",
      scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa20",
      projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa10",
      observedAt: "2026-08-23T20:00:00.000Z"
    });

    expect(JSON.stringify(aiFinding)).not.toContain(opaqueCredential);
    expect(JSON.stringify(normalized)).not.toContain(opaqueCredential);
    expect(normalized.evidence[0]).toMatchObject({
      location: "src/ai.ts:1",
      stableLocation: "src/ai.ts:1",
      excerpt: expect.stringMatching(/^REL_AICOST_001: /),
      hash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/)
    });
    expect(normalized.remediation.verification.length).toBeGreaterThan(0);
  });

  it("stops during iteration after a small per-rule budget on one million matches", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        {
          path: "supabase/migrations/flood.sql",
          content: "using(true);\n".repeat(1_000_000)
        }
      ],
      observedAt: "2026-08-23T20:00:00.000Z",
      limits: {
        maxFindings: 10,
        maxFindingsPerRule: 3,
        maxFileBytes: 20_000_000,
        maxTotalBytes: 20_000_000
      }
    });

    expect(result.findings).toHaveLength(3);
    expect(
      result.findings.every(({ ruleId }) => ruleId === "SEC_RLS_003")
    ).toBe(true);
    expect(result).toMatchObject({
      coverage: "incomplete",
      coverageReason: expect.stringContaining(
        "per-rule limit of 3 findings was exceeded: SEC_RLS_003"
      )
    });
  }, 15_000);

  it("distinguishes an exact completed budget from a genuinely exceeded budget", async () => {
    const scan = (count: number) =>
      scanFirstPartyRepository({
        files: [
          {
            path: "supabase/migrations/policies.sql",
            content: "using(true);\n".repeat(count)
          }
        ],
        observedAt: "2026-08-23T20:00:00.000Z",
        limits: { maxFindings: 3, maxFindingsPerRule: 3 }
      });

    await expect(scan(3)).resolves.toMatchObject({
      coverage: "completed",
      findings: expect.arrayContaining([
        expect.objectContaining({ ruleId: "SEC_RLS_003" })
      ])
    });
    await expect(scan(4)).resolves.toMatchObject({
      coverage: "incomplete",
      findings: expect.arrayContaining([
        expect.objectContaining({ ruleId: "SEC_RLS_003" })
      ])
    });
  });

  it("enforces the engine budget across different rules with a German reason", async () => {
    const result = await scanFirstPartyRepository(
      {
        files: [
          {
            path: "supabase/migrations/policies.sql",
            content:
              "using(true);\nusing(true);\nwith check(true);\nwith check(true);\n"
          }
        ],
        observedAt: "2026-08-23T20:00:00.000Z",
        limits: { maxFindings: 3, maxFindingsPerRule: 2 }
      },
      "de"
    );

    expect(result.findings).toHaveLength(3);
    expect(new Set(result.findings.map(({ ruleId }) => ruleId))).toEqual(
      new Set(["SEC_RLS_003", "SEC_RLS_004"])
    );
    expect(result).toMatchObject({
      coverage: "incomplete",
      coverageReason: expect.stringContaining(
        "Engine Limit von 3 Befunden wurde überschritten"
      )
    });
  });

  it("marks scanner-observed and upstream file omissions incomplete", async () => {
    const result = await scanFirstPartyRepository({
      files: [
        { path: "src/oversized.ts", content: "x".repeat(101) },
        { path: "src/clean.ts", content: "export const clean = true;" }
      ],
      observedAt: "2026-08-23T20:00:00.000Z",
      fileCoverage: {
        omittedFileCount: 2,
        reasons: ["upstream_encoding_limit"]
      },
      limits: { maxFileBytes: 100 }
    });

    expect(result.findings).toEqual([]);
    expect(result).toMatchObject({
      coverage: "incomplete",
      coverageReason: expect.stringMatching(
        /3 files were omitted.*scanner_file_size_limit.*upstream_encoding_limit/
      )
    });
  });
});
