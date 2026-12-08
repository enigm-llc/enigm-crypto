// Content checks for documentation shipped in the public package.
//
// Private names (the ENIGM_PRIVATE_MARKERS secret) must not appear in shipped documentation. A
// bibliography may still have to cite third-party work whose author or title contains one of
// them. Such entries go between `<!-- public-citations -->` and `<!-- /public-citations -->`:
// inside that block the private-name check alone is lifted, every line must belong to a list
// item (a citation, not prose), and every other check still applies to the whole document.

const OPEN = '<!-- public-citations -->';
const CLOSE = '<!-- /public-citations -->';
const INTERNAL = /\b(?:ChatGPT|OpenAI|superpowers|agentic|SKILL\.md)\b|\/Users\/|\/Desktop\/projects\//iu;
const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\/]/gu, '\\$&');

/** Text of the document outside its citation blocks; throws on a malformed block. */
function outsideCitations(text) {
  const outside = [];
  let rest = text;
  for (;;) {
    const open = rest.indexOf(OPEN);
    const close = rest.indexOf(CLOSE);
    if (open < 0) {
      if (close >= 0) throw new Error('citation block closed without being opened');
      outside.push(rest);
      return outside.join('\n');
    }
    if (close < 0) throw new Error('citation block not closed');
    if (close < open) throw new Error('citation block closed without being opened');
    outside.push(rest.slice(0, open));
    const block = rest.slice(open + OPEN.length, close);
    if (block.includes(OPEN)) throw new Error('citation block opened twice');
    const lines = block.split('\n').filter(line => line.trim() !== '');
    if (lines.length === 0) throw new Error('empty citation block');
    if (!lines[0].startsWith('- ')) throw new Error('citation block must start with a list item');
    for (const line of lines) {
      if (!/^(?:- |  )\S/u.test(line)) throw new Error(`citation block holds a line that is not a list item: ${line.trim()}`);
    }
    rest = rest.slice(close + CLOSE.length);
  }
}

/**
 * The reason a shipped document must not be published, or null.
 * @param {string} text
 * @param {string[]} privateMarkers
 */
export function internalContent(text, privateMarkers) {
  if (INTERNAL.test(text)) return 'internal tooling or local path';
  let outside;
  try {
    outside = outsideCitations(text);
  } catch (error) {
    return error.message;
  }
  if (privateMarkers.length > 0) {
    const names = new RegExp(String.raw`\b(?:${privateMarkers.map(escapeRegExp).join('|')})\b`, 'iu');
    if (names.test(outside)) return 'private name outside a citation block';
  }
  return null;
}
