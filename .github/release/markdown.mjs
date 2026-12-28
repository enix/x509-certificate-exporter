// An opener can follow an even number of backslashes. Like the changelog
// preset, cap delimiter runs at 16 to bound rescans of unmatched delimiters.
// A span may wrap at a soft line break, but cannot cross a blank line.
const inlineCode = /(?<![\\`])((?:\\\\)*)(`{1,16})(?!`)(?:[^\n]|\n(?![ \t]*\n))*?(?<!`)\2(?!`)/g;

export function mapProse(text, format, formatCode = (code) => code) {
  let result = "";
  let start = 0;
  for (const span of text.matchAll(inlineCode)) {
    const opening = span.index + span[1].length;
    result += format(text.slice(start, opening), start) + formatCode(span[0].slice(span[1].length));
    start = span.index + span[0].length;
  }
  return result + format(text.slice(start), start);
}
