export function stripeWebhook(req: { body: { type: string } }) {
  const event = req.body;
  return { provider: "stripe", type: event.type };
}
