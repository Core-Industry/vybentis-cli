export async function POST(request: Request) {
  const input = await request.json();
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price_data: { unit_amount: input.amount } }]
  });
  return Response.json(session);
}
