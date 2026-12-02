const tokenRegex = /x/;
function scan(input) {
  const m = tokenRegex.exec(input);
  return m;
}
