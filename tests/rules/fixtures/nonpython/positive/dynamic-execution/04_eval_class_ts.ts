export class Sandbox {
  run(expr: string): string {
    const out = eval(expr);
    return String(out);
  }
}
