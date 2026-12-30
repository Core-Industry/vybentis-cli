export async function POST(request: Request) {
  const data = await request.json();
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price_data: { unit_amount: data.amount } }]
  });
  return Response.json(session);
}
