import { test } from 'node:test';
import assert from 'node:assert/strict';
import { websiteProjectMatches, websiteRootPath, sortWebsiteRows } from '../web/src/websiteWorkspace.ts';
const site=(id,domain,php,mode)=>({id,domain,php_version_id:php,status:'running',name:domain,slug:'site',runtime_instance_id:'',settings_revision:0,created_at:'2026-11-28T00:00:00Z',settings:{domains:[],mode}});
test('project membership comes from the configured mode and PHP binding, never guessed names or ports',()=>{
 const files=site('1','python-api.example.test','','files'),proxy=site('2','php.example.test','','proxy'),php=site('3','static.example.test','php-8.5.6','files');
 assert.equal(websiteProjectMatches(files,'php'),true);assert.equal(websiteProjectMatches(files,'html'),true);
 assert.equal(websiteProjectMatches(proxy,'proxy'),true);assert.equal(websiteProjectMatches(proxy,'php'),false);assert.equal(websiteProjectMatches(proxy,'html'),false);
 assert.equal(websiteProjectMatches(php,'html'),false);
});
test('sorting is stable by identity and leaves the live inventory order intact',()=>{
 const rows=[site('2','b.test','','files'),site('1','a.test','','files'),site('3','b.test','','files')];
 assert.deepEqual(sortWebsiteRows(rows,'domain',1).map(x=>x.id),['1','2','3']);
 assert.deepEqual(sortWebsiteRows(rows,'domain',-1).map(x=>x.id),['3','2','1']);
 assert.deepEqual(rows.map(x=>x.id),['2','1','3']);
});
test('directory link preserves the actual site ID and selected document subdirectory',()=>{
 const row=site('a'.repeat(32),'a.example.test','','files');row.settings.document_root='app/public';
 assert.equal(websiteRootPath(row),'/srv/panel/sites/'+row.id+'/public/app/public');
});
