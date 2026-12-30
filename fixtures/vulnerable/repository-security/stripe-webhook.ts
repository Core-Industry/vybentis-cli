export async function POST(request: Request) {
  const event = await request.json();
  return Response.json({
    accepted: event.type === "checkout.session.completed",
    provider: "stripe"
  });
}
