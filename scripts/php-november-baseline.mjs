import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

export const phpNovemberBaseline = JSON.parse(
  readFileSync(new URL('./php-november-baseline.json', import.meta.url), 'utf8'),
);

export function beforePHPNovemberRelease(file, text) {
  const record = phpNovemberBaseline[file];
  if (!record || !record.changes.some(({ current }) => text.includes(current))) {
    return text;
  }
  for (const { current, previous } of record.changes) {
    assert.equal(
      text.split(current).length,
      2,
      `missing, altered or duplicate PHP November source fragment: ${file}`,
    );
    text = text.replace(current, () => previous);
  }
  return text;
}
