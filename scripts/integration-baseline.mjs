// Source-only exact reverse patches keep every historical whole-file pin.
// Unknown edits outside a hunk survive for the original digest check; missing,
// duplicate or changed hunk bytes fail. Production/build inputs are untouched.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const bytes=readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url));
assert.equal(createHash('sha256').update(bytes).digest('hex'),"9d9c5814b1270c6593f4fc360c0e2bc35eab62ecc124d6f9599a6886bec6afca");
const data=JSON.parse(bytes);assert.equal(data.format,1);
export function reverseIntegration(file,text) {
 // Historical tests spell the same immutable Node executable as an absolute
 // macOS path. Recognize that presentation only while the actual portable
 // declaration remains; exact reverse hunks still reject every missing gate.
 if(file==='packaging/build-release.sh' && text.includes('NODE_BIN="$(command -v node)"')) text=text.replaceAll('/opt/homebrew/bin/node','"$NODE_BIN"').replaceAll('/opt/homebrew/bin/npm','"$NPM_BIN"');
 const plan=data.files[file];assert(plan,'unknown integration baseline file');
 if(plan.combined_commands) for(const command of plan.combined_commands) assert.equal(text.split(command).length,2,'missing, changed or duplicated actual build command');
 assert.equal(typeof text,'string');
 for(const hunk of plan.hunks){
  assert(hunk.combined && hunk.historical && hunk.combined!==hunk.historical);
  assert.equal(text.split(hunk.combined).length,2,'missing, changed or duplicated integrated source hunk: '+file);
  text=text.replace(hunk.combined,()=>hunk.historical);
 }
 return text;
}
