// Run the production shared decoder and transport with the test's isolated
// fetch adapter. No production response/error semantics are reimplemented.
import {readFileSync} from 'node:fs';
import ts from '../web/node_modules/typescript/lib/typescript.js';
const source=readFileSync(new URL('../web/src/readJSONResponse.ts',import.meta.url),'utf8');
const js=ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS}}).outputText;
export function actualPanelTransport(fetch){
 const output={};new Function('exports','fetch',js)(output,fetch);return output;
}
