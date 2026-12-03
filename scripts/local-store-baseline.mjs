// Reverse exactly the reviewed local-store presentation edits for historical
// full-file guards. Extra edits remain visible to the original digest checks.
import assert from 'node:assert/strict';
export const localStoreAppEdits=Object.freeze([
 ['import { softwareInstallState, uniqueSoftwareStatus, localSoftwareVersionLabel } from "./softwareState";',
  'import { softwareInstallState, uniqueSoftwareStatus } from "./softwareState";'],
 [`                    <SoftwareLogo :family="app.family === 'module' ? app.id : app.family" />`,
  '                    <SoftwareLogo :family="app.family" />'],
 ['                    <div class="runtime-product"><h2>{{ app.name }}</h2><span>{{ localSoftwareVersionLabel(app, softwareStatus(app.id)) }} · {{ app.source }}</span></div>',
  '                    <div class="runtime-product"><h2>{{ app.name }}</h2><span>v{{ app.version }} · {{ app.source }}</span></div>'],
].map(pair=>Object.freeze(pair)));
export function beforeLocalStoreApp(text){
 if(!localStoreAppEdits.some(([after])=>text.includes(after)))return text;
 for(const [after,before]of localStoreAppEdits){
  assert.equal(text.split(after).length,2,'missing changed or duplicated reviewed local-store fragment');
  text=text.replace(after,()=>before);
 }
 return text;
}
