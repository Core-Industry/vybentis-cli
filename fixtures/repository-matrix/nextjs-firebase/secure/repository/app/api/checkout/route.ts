export async function POST() {
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price: "price_from_server_catalog", quantity: 1 }]
  });
  return Response.json(session);
}
