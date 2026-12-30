export async function POST(request: Request) {
  const input = await request.text();
  const response = await openai.chat.completions.create({
    model: "fixture-model",
    messages: [{ role: "user", content: input }],
    max_tokens: 400
  });
  return Response.json(response);
}
