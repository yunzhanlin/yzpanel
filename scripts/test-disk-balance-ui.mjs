import test from 'node:test';
import assert from 'node:assert/strict';
import {rankUsage,relativeSize} from '../web/src/diskRanking.ts';
import {appendNodes,nodeIssue} from '../web/src/balanceNodes.ts';

test('排行按精确字节筛选、切换口径且保留报告原顺序',()=>{
  const rows=[{path:'/a.LOG',logical_bytes:'1048576',allocated_bytes:'9007199254740992'},
    {path:'/b.log',logical_bytes:'1',allocated_bytes:'9007199254740993'}];
  assert.deepEqual(rankUsage(rows,'log','allocated_bytes',0),[rows[1],rows[0]]);
  assert.deepEqual(rankUsage(rows,' LOG ','logical_bytes',1),[rows[0]]);
  assert.equal(relativeSize('0','0'),0);
  assert.equal(relativeSize('1','4'),25);
});
test('批量加入主备节点，任一行出错都不改原列表',()=>{
  const nodes=appendNodes([], '192.0.2.1:80\n[2001:db8::1]:443 100 备');
  assert.equal(nodes[0].weight,1);
  assert.equal(nodes[1].backup,true);
  assert.match(nodeIssue(nodes,true),/粘滞/);
  assert.match(nodeIssue(nodes.slice(1),false),/主节点/);
  for(const line of ['192.0.2.1:80','127.0.0.1:0','999.1.1.1:80','localhost:80','127.0.0.1:65536','127.0.0.1:80 101','[::1]:80 3 错'])
    assert.throws(()=>appendNodes(nodes,'192.0.2.2:80\n'+line));
  assert.throws(()=>appendNodes(nodes,Array(16).fill('127.0.0.1:80').join('\n')),/16/);
  assert.equal(nodes.length,2);
});

import {finishedReply,job} from './host-disk-fixture.mjs';
import {validHostReply} from '../web/src/hostDisk.ts';
test('兼容旧报告，目录文件数不得超过已扫描普通文件数',()=>{
  const reply=structuredClone(finishedReply);
  assert(validHostReply(reply,job));
  const dir=reply.result.report.top_directories[0];
  dir.file_entries='0';
  assert(validHostReply(reply,job));
  for(const value of ['-1','1.2','999999999999',1]){
    dir.file_entries=value;
    assert.equal(validHostReply(reply,job),false);
  }
});

import {probeStatus} from '../web/src/balanceNodes.ts';
test('探测缺失、过期和工作进程不可用时不显示正常',()=>{
  const row={state:'healthy',checked_at:'2026-12-14T09:00:00Z',stale:false};
  assert.equal(probeStatus(row),'正常');
  assert.equal(probeStatus({...row,traffic_excluded:true}),'正常');
  assert.equal(probeStatus({...row,state:'unhealthy'}),'异常');
  assert.equal(probeStatus({...row,checked_at:''}),'待核对');
  assert.equal(probeStatus({...row,stale:true}),'已过期');
  assert.equal(probeStatus({...row,worker_error:'不可用'}),'未运行');
});
