// Treat matching backtick runs as literal code. Match the changelog preset's
// 16-backtick limit so malformed input cannot trigger unbounded rescanning.
const inlineCode = /(?<!`)(`{1,16})(?!`)[^\n]*?(?<!`)\1(?!`)/g;

export function mapProse(text, format) {
  let result = "";
  let start = 0;
  for (const span of text.matchAll(inlineCode)) {
    result += format(text.slice(start, span.index), start) + span[0];
    start = span.index + span[0].length;
  }
  return result + format(text.slice(start), start);
}
