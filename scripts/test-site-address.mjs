import test from 'node:test';
import assert from 'node:assert/strict';
import {publicSiteURL,siteAddressHint} from '../web/src/siteAddress.ts';
const site={domain:'www.example.test',settings:{public_ingress:true}};
test('private/default/unknown ingress never exposes the server-only 19101 port',()=>{
 for(const settings of [undefined,{}, {public_ingress:false},{public_ingress:'false'},{public_ingress:1}]){
  const item={domain:site.domain,settings};assert.equal(publicSiteURL(item),'');assert.ok(!siteAddressHint(item).includes('19101'));
 }
});
test('configured public HTTP and bound HTTPS use their standard website origins',()=>{
 assert.equal(publicSiteURL(site),'http://www.example.test');
 assert.equal(publicSiteURL({...site,settings:{...site.settings,tls:{certificate_id:'a'.repeat(32)}}}),'https://www.example.test');
 assert.equal(publicSiteURL({...site,settings:{...site.settings,tls:null}}),'http://www.example.test');
 assert.match(siteAddressHint(site),/实际可达性需另行确认/);
});
test('localhost never navigates the remote administrator to their own machine',()=>{
 for(const domain of ['my-site.localhost','a.my-site.localhost']){const item={...site,domain};assert.equal(publicSiteURL(item),'');assert.match(siteAddressHint(item),/仅供本机测试/);}
});
test('malformed or unconfirmed TLS never silently falls back to unencrypted navigation',()=>{
 for(const tls of [{},{certificate_id:''},{certificate_id:true},{certificate_id:'not-a-certificate'}])assert.equal(publicSiteURL({...site,settings:{...site.settings,tls}}),'');
});
test('hostname input cannot introduce a scheme, credentials, port, path or browser IP rewrite',()=>{
 for(const domain of ['https://www.example.test','a@www.example.test','www.example.test:443','www.example.test/path','www.example.test?x=1','www.example.test#x','www.example.test.','EXAMPLE.test','www..test','-bad.test','bad-.test','bad_name.test','127.0.0.1','127.1','0x7f.1','192.0.2.1','999.999.999.999','[::1]','a'.repeat(64)+'.test','a'.repeat(254)])assert.equal(publicSiteURL({...site,domain}),'',domain);
 assert.equal(publicSiteURL({...site,domain:'xn--fsqu00a.example'}),'http://xn--fsqu00a.example');
});
