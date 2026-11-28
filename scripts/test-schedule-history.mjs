import test from 'node:test';
import assert from 'node:assert/strict';
import { checkedScheduleLatest, checkedScheduleRuns, checkedScheduleRunPage, checkedRecentScheduleRuns } from '../web/src/scheduleHistory.ts';
const id='1'.repeat(32),other='2'.repeat(32);
const run={id:'a'.repeat(32),schedule_id:id,schedule_name:'quiet',state:'failed',trigger:'scheduled',scheduled_for:1,started_at:2,finished_at:3};
test('complete per-task map retains a quiet old failure and explicit absent retained history',()=>{
  const map={[id]:run,[other]:null};
  assert.equal(checkedScheduleLatest([{id},{id:other}],map),map);
  assert.deepEqual(checkedScheduleLatest([],{}),{});
});
test('history cursor is the last owned row of a full page, and the global window declares its ordering',()=>{
  const rows=Array.from({length:100},(_,i)=>({...run,id:(i+1).toString(16).padStart(32,'a')}));
  assert.equal(checkedScheduleRunPage({runs:rows,order:'submission_desc',next_before:rows.at(-1).id},id).next_before,rows.at(-1).id);
  assert.deepEqual(checkedScheduleRunPage({runs:[],order:'submission_desc'},id).runs,[]);
  for(const value of [{runs:rows,order:'due_desc'}, {runs:rows,order:'submission_desc',next_before:other}, {runs:[run],order:'submission_desc',next_before:run.id}]) assert.throws(()=>checkedScheduleRunPage(value,id));
  assert.equal(checkedRecentScheduleRuns(rows,'submission_desc'),rows);
  assert.throws(()=>checkedRecentScheduleRuns(rows,undefined));
});
test('missing, partial, duplicate and cross-task projections fail visibly instead of falling back to a recent window',()=>{
  for(const value of [undefined,null,[],{}, {[id]:run,[other]:run}, {[id]:{...run,state:'success'}}, {[id]:{...run,started_at:'2'}}, {[id]:{...run,schedule_id:other}}]) assert.throws(()=>checkedScheduleLatest([{id}],value));
  assert.throws(()=>checkedScheduleLatest([{id},{id}],{[id]:run}));
});
test('dedicated logs preserve server insertion order and reject another task, duplicate ids or overflow',()=>{
  const overdue={...run,id:'b'.repeat(32),state:'queued',scheduled_for:0,started_at:0,finished_at:0};
  assert.deepEqual(checkedScheduleRuns([overdue,run],id),[overdue,run]);
  assert.deepEqual(checkedScheduleRuns([],id),[]);
  for(const rows of [[run,run],[{...run,schedule_id:other}],Array(101).fill(run),null,[{...run,trigger:'unknown'}]]) assert.throws(()=>checkedScheduleRuns(rows,id));
});
