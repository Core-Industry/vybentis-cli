export async function answer(input: string) {
  return openai.chat.completions.create({
    model: "fixture-model",
    messages: [{ role: "user", content: input }],
    max_tokens: 400
  });
}
