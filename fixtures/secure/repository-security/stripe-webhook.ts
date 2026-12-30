export async function POST(request: Request) {
  const rawBody = await request.text();
  const event = stripe.webhooks.constructEvent(
    rawBody,
    request.headers.get("stripe-signature"),
    secret
  );
  return Response.json({
    accepted: event.type === "checkout.session.completed"
  });
}
