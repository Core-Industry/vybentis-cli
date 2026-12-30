export function createCheckout(body: { amount: number }) {
  return stripe.checkout.sessions.create({
    line_items: [{ price_data: { unit_amount: body.amount } }]
  });
}
