import { panelBase } from './panelBase.ts';

export const releaseVersion = /^\d+\.\d+\.\d+(?:-dev\.\d+-m\d+)?$/;
export type UpdateRelease = {version:string;current:string;repository:string;preview:boolean;update_available:boolean;blocked_reason?:string};
export function validUpdateRelease(value:unknown):value is UpdateRelease {
 const v=value as UpdateRelease;
 return !!v&&typeof v.version==='string'&&v.version.length<64&&releaseVersion.test(v.version)&&typeof v.current==='string'&&v.current.length<64&&releaseVersion.test(v.current)&&v.repository==='yunzhanlin/yzpanel'&&typeof v.preview==='boolean'&&typeof v.update_available==='boolean'&&(!v.update_available||v.version!==v.current)&&(v.blocked_reason===undefined||typeof v.blocked_reason==='string');
}
export function reminderKey(actor:string,host=location.host,base=panelBase()){return `yzpanel-update-reminder:${host}${base}:${encodeURIComponent(actor)}`;}
export function readReminder(storage:Pick<Storage,'getItem'>,key:string){try{const v=storage.getItem(key);return v&&v.length<64&&releaseVersion.test(v)?v:'';}catch{return '';}}
export function saveReminder(storage:Pick<Storage,'setItem'>,key:string,version:string){if(!releaseVersion.test(version))return;try{storage.setItem(key,version);}catch{}}
// A real login begins a new reminder session. Restoring an existing login on
// refresh deliberately does not clear the user's "later" choice.
export function resetLoginUpdateReminder(actor:string){try{sessionStorage.removeItem(reminderKey(actor)+':later');}catch{}}

// Keep the machine-readable identifier intact in updater requests and receipts.
export function panelVersionLabel(version: string) {
  if (version === "1.1.0-dev.20261213-m819") return "1.1.beta.20261213.6";
  if (version === "1.1.0-dev.20261213-m818") return "1.1.beta.20261213.5";
  if (version === "1.1.0-dev.20261213-m817") return "1.1.beta.20261213.4";
  if (version === "1.1.0-dev.20261213-m816") return "1.1.beta.20261213.3";
  if (version === "1.1.0-dev.20261213-m815") return "1.1.beta.20261213.2";
  if (version === "1.1.0-dev.20261213-m814") return "1.1.beta.20261213.1";
  return version.replace(/^(\d+)\.(\d+)\.0-dev\.(20\d{6})-m8(?:0[89]|1[0-3])$/, '$1.$2.beta.$3');
}
