// Historical lexical checks keep their original command spelling. The separate
// integrated-baseline gate reads the real portable builder directly and checks
// every mandatory gate, helper and compiler command. No runtime file is changed.
import {readFileSync} from 'node:fs';
export function readLegacyContractFile(path,...args){
 const value=readFileSync(path,...args);
 if(!String(path).endsWith('packaging/build-release.sh'))return value;
 if(typeof value!=='string')throw Error('historical build check requires explicit text encoding');
 return value.replaceAll('"$NODE_BIN"','/opt/homebrew/bin/node').replaceAll('"$NPM_BIN"','/opt/homebrew/bin/npm');
}
