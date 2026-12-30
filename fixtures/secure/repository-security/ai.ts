await openai.responses.create({
  model: "example-model",
  input,
  max_output_tokens: 800
});
