export function stripeWebhook(req: {
  rawBody: string;
  headers: { signature: string };
}) {
  return stripe.webhooks.constructEvent(
    req.rawBody,
    req.headers.signature,
    process.env.STRIPE_WEBHOOK_SECRET
  );
}
