export async function POST(request: Request) {
  const input = await request.text();
  const response = await openai.responses.create({
    model: "fixture-model",
    input
  });
  return Response.json(response);
}
