export function checkout(req: { body: { amount: number } }) {
  return stripe.checkout.sessions.create({
    line_items: [{ price_data: { unit_amount: req.body.amount } }]
  });
}
