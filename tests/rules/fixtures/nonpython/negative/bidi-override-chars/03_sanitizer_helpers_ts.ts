const stripInvisible = (s: string) =>
  s.replace(/[\u2066-\u2069]/g, "");
