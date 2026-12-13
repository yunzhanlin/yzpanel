import test from 'node:test';
import assert from 'node:assert/strict';
import {firstOverlap,filterRules,ruleCSV,ruleDiff,ruleProblem} from '../web/src/firewallRules.ts';

const first = {id:"a",name:"开发机",protocol:"tcp",source:"192.0.2.0/24",port_from:8000,port_to:8010,action:"accept",enabled:true};
const second = {...first,id:"b",name:"测试",protocol:"udp",source:"2001:db8::/32",action:"drop",enabled:false};
const rules = [first,second];
test("filters keep original positions and match inclusive ranges",()=>{
  for(const q of ["8000","8005","8010","DB8","测试"])
    assert.deepEqual(filterRules(rules,q,"udp","drop","disabled"),[{rule:second,index:1}]);
  assert.equal(filterRules(rules,"8011","","","").length,0);
  assert.equal(filterRules(rules,"","tcp","accept","enabled").length,1);
});
test("draft changes distinguish reordering and enablement",()=>{
  assert.deepEqual(ruleDiff(rules,structuredClone(rules)),[]);
  assert.match(ruleDiff(rules,[second,first])[0],/顺序/);
  assert.equal(ruleDiff(rules,[{...second,enabled:true},{...first,id:""}]).length,3);
});
test("invalid drafts cannot silently widen source or invert a port range",()=>{
  assert.equal(ruleProblem(rules),"");
  for(const patch of [{name:" "},{source:""},{port_from:0},{port_to:70000},{port_to:7999},{port_to:undefined}])
    assert.match(ruleProblem([first,{...second,...patch}]),/第 2 条/);
  assert.ok(ruleProblem(Array(101).fill(first)));
});
test("CSV escapes formula prefixes, delimiters and quotes",()=>{
  const csv=ruleCSV([{index:4,rule:{...second,name:' =x,"name"'}}]);
  assert.ok(csv.includes('5,"\' =x,""name"""'));
  assert.ok(csv.endsWith(",drop,停用"));
});
test("same-source overlap respects order, protocol, disabled rows and touching boundaries",()=>{
  const clash={...first,port_from:8010,port_to:8020,action:"drop"};
  assert.deepEqual(firstOverlap([first,second,clash]),{first:1,later:3,from:8010,to:8010,conflict:true});
  for(const patch of [{enabled:false},{protocol:"udp"},{source:"::/0"},{port_from:8011}])
    assert.equal(firstOverlap([first,{...clash,...patch}]),undefined);
});
