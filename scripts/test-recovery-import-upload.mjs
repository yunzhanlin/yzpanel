import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';

// Match the browser's extensionless TS import for this one source dependency.
// Execute the production uploader and SHA implementation without copying them.
const uploaderURL = new URL('../web/src/recoveryImportUpload.ts', import.meta.url).href;
registerHooks({resolve(specifier, context, nextResolve) {
  if (specifier === './sha256' && context.parentURL === uploaderURL)
    return nextResolve(new URL('../web/src/sha256.ts', import.meta.url).href, context);
  return nextResolve(specifier, context);
}});
const {checkedImportReceipt, uploadRecoveryImport} = await import(uploaderURL);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const max = 32 * 1024 * 1024;

function harness(bytes = new TextEncoder().encode('panel-upload-v1\n'), offset = 0) {
  const file = new File([bytes], 'original.prset.age');
  const metadata = {id: 'a'.repeat(32), name: file.name, bytes: file.size, sha256: digest(bytes)};
  let server = {...metadata, received: offset, state: 'receiving'};
  let active = true;
  const calls = [], receipts = [];
  const options = {
    file, metadata, isActive: () => active,
    reserve: async value => {calls.push({kind:'reserve', value:{...value}}); return {...server};},
    read: async id => {calls.push({kind:'read', id}); return {...server};},
    sendChunk: async (id, at, hash, chunk) => {
      const data = new Uint8Array(await chunk.arrayBuffer());
      calls.push({kind:'chunk', id, offset:at, bytes:data.length, sha256:hash});
      assert.equal(id, 'a'.repeat(32)); assert.equal(at, server.received);
      assert.equal(hash, digest(data)); assert.deepEqual(data, bytes.slice(at, at+data.length));
      server = {...server, received:at+data.length, state:at+data.length===file.size?'verifying':'receiving'};
      return {...server};
    },
    onReceipt: value => receipts.push({...value}),
  };
  return {options,calls,receipts,metadata,file,get server(){return server;},set server(v){server=v;},stop(){active=false;}};
}

test('normal bounded chunks contain actual source bytes and SHA; resume starts at original recorded offset', async () => {
  const bytes = new Uint8Array(max+13); for(let i=0;i<bytes.length;i++)bytes[i]=i%251;
  const h=harness(bytes, 7); const result=await uploadRecoveryImport(h.options);
  assert.equal(result.state,'verifying'); assert.equal(result.received,bytes.length);
  assert.deepEqual(h.calls.filter(x=>x.kind==='chunk').map(x=>[x.offset,x.bytes]),[[7,max],[7+max,6]]);
  assert.equal(h.calls.filter(x=>x.kind==='reserve').length,1);
});

test('changing UI metadata after reservation cannot change original read or chunk identity', async () => {
  const h=harness(), original=h.options.reserve;
  h.options.reserve=async value=>{assert.equal(Object.isFrozen(value),true);h.options.metadata.id='b'.repeat(32);h.options.metadata.name='other.prset.age';return original(value);};
  await uploadRecoveryImport(h.options);
  assert(h.calls.filter(x=>x.kind!=='reserve').every(x=>x.id==='a'.repeat(32)));
});

test('lost chunk reply observes once and never sends another chunk until a new explicit call', async () => {
  const h=harness(new Uint8Array(max+1)), send=h.options.sendChunk;
  h.options.sendChunk=async(...args)=>{await send(...args);throw new TypeError('lost after actual fixture write');};
  await assert.rejects(uploadRecoveryImport(h.options),/lost after/);
  assert.equal(h.calls.filter(x=>x.kind==='chunk').length,1);
  assert.equal(h.calls.filter(x=>x.kind==='read').length,2);
  assert.equal(h.receipts.at(-1).received,max);
  h.options.sendChunk=send; await uploadRecoveryImport(h.options);
  assert.deepEqual(h.calls.filter(x=>x.kind==='chunk').map(x=>x.offset),[0,max]);
});

test('lost reservation reply only observes original id and does not automatically transfer', async () => {
  const h=harness();h.options.reserve=async value=>{h.calls.push({kind:'reserve',value});throw new TypeError('lost reservation');};
  await assert.rejects(uploadRecoveryImport(h.options),/lost reservation/);
  assert.deepEqual(h.calls.map(x=>x.kind),['reserve','read']);assert.equal(h.receipts.at(-1).id,'a'.repeat(32));
});

test('foreign metadata and malformed progress are rejected before any chunk authority', async t => {
  const changes=[{id:'b'.repeat(32)},{name:'other.prset.age'},{bytes:99},{sha256:'0'.repeat(64)},{received:-1},{received:0.5},{received:Infinity},{received:1,state:'uploaded'},{state:'unknown'}];
  for(const change of changes)await t.test(JSON.stringify(change),async()=>{
    const h=harness();h.options.reserve=async()=>({...h.server,...change});
    await assert.rejects(uploadRecoveryImport(h.options),/回执/);assert.equal(h.calls.filter(x=>x.kind==='chunk').length,0);
  });
});

test('invalid acknowledgement stops without skipping ahead, even if later original read is valid', async () => {
  const h=harness(new Uint8Array(max+3));h.options.sendChunk=async()=>({...h.server,received:1});
  await assert.rejects(uploadRecoveryImport(h.options),/偏移/);
  assert.equal(h.calls.filter(x=>x.kind==='read').length,2);assert.equal(h.receipts.at(-1).received,0);
});

test('failed followup read cannot replace the last verified receipt with a foreign one', async () => {
  const h=harness(), read=h.options.read;let n=0;
  h.options.read=async id=>{const v=await read(id);return ++n===2?{...v,id:'b'.repeat(32)}:v;};
  h.options.sendChunk=async()=>{throw new Error('wire failed');};
  await assert.rejects(uploadRecoveryImport(h.options),/wire failed/);assert.equal(h.receipts.at(-1).id,'a'.repeat(32));
});

test('recorded progress cannot move backwards on the next read', async () => {
  const h=harness(new Uint8Array(30),12);h.options.read=async()=>({...h.server,received:4});
  await assert.rejects(uploadRecoveryImport(h.options),/回退/);assert.equal(h.receipts.at(-1).received,12);assert.equal(h.calls.filter(x=>x.kind==='chunk').length,0);
});

test('unmount during reservation leaves that result unknown and starts no new reads or chunks', async () => {
  const h=harness(),reserve=h.options.reserve;h.options.reserve=async value=>{const v=await reserve(value);h.stop();return v;};
  await assert.rejects(uploadRecoveryImport(h.options),/离开/);assert.deepEqual(h.calls.map(x=>x.kind),['reserve']);assert.equal(h.receipts.length,0);
});

test('unmount after acknowledged chunk does not dispatch another chunk or status read', async () => {
  const h=harness(new Uint8Array(max+1)),send=h.options.sendChunk;h.options.sendChunk=async(...args)=>{const v=await send(...args);h.stop();return v;};
  await assert.rejects(uploadRecoveryImport(h.options),/离开/);assert.equal(h.calls.filter(x=>x.kind==='chunk').length,1);assert.equal(h.calls.filter(x=>x.kind==='read').length,1);
});

test('wrong selected file or invalid metadata starts no reservation or read', async t => {
  for(const name of ['filename','length','extension','unsafe','overlong'])await t.test(name,async()=>{
    const h=harness();
    if(name==='filename')h.options.file=new File(['panel-upload-v1\n'],'other.prset.age');
    if(name==='length')h.options.file=new File(['different'],'original.prset.age');
    if(name==='extension')h.options.metadata.name='original.age';
    if(name==='unsafe')h.options.metadata.name='../original.prset.age';
    if(name==='overlong')h.options.metadata.name='文'.repeat(60)+'.prset.age';
    await assert.rejects(uploadRecoveryImport(h.options),/原集合/);assert.equal(h.calls.length,0);
  });
});

test('already uploaded or digest-failed receipts never trigger another write', async () => {
  for(const state of ['uploaded','verify_failed','verify_interrupted','verifying']){
    const h=harness();h.server={...h.server,received:h.file.size,state};const result=await uploadRecoveryImport(h.options);
    assert.equal(result.state,state);assert.deepEqual(h.calls.map(x=>x.kind),['reserve','read']);
  }
});

test('returned and published receipt objects cannot mutate ongoing upload authority', async () => {
  const h=harness();h.options.onReceipt=value=>{value.id='b'.repeat(32);value.received=999;};
  const result=await uploadRecoveryImport(h.options);assert.equal(result.id,'a'.repeat(32));assert.equal(result.received,h.file.size);
  const checked=checkedImportReceipt({...h.server},h.metadata);assert.notEqual(checked,h.server);
});
