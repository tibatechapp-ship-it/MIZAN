const parser = { eval: (t: string) => t };
function go(text: string) {
  const parsed = parser.eval(text);
  return parsed;
}
