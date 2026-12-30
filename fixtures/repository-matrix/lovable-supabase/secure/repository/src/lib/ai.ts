export async function summarize(input: string) {
  return openai.responses.create({
    model: "fixture-model",
    input,
    max_output_tokens: 400
  });
}
