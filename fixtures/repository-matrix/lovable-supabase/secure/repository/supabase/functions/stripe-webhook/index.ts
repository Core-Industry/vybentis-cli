export async function handleStripeWebhook(request: Request) {
  const rawBody = await request.text();
  const event = stripe.webhooks.constructEvent(
    rawBody,
    request.headers.get("stripe-signature"),
    process.env.STRIPE_WEBHOOK_SECRET
  );
  return Response.json({
    accepted: event.type === "checkout.session.completed"
  });
}
