stripe.checkout.sessions.create({
  line_items: [{ price: trustedPriceId, quantity: 1 }]
});
