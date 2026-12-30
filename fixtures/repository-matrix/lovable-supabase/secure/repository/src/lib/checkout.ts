export function createCheckout() {
  return stripe.checkout.sessions.create({
    line_items: [{ price: "price_from_server_catalog", quantity: 1 }]
  });
}
