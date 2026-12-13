import test from "node:test";
import assert from "node:assert/strict";
import { httpFields, httpProblem, parseTuningText } from "../web/src/nginxDirectives.ts";
import { localForwardCommand } from "../web/src/localForwardCommand.ts";

const workers = "worker_processes auto;\nworker_connections 4096;";
const current = Object.freeze(Object.fromEntries(httpFields.map(([key]) => [key, key==="gzip" ? "off" : ""])));

test("worker and HTTP edits only replace specified values in the draft", () => {
  const parsed = parseTuningText(workers + "\r\n# HTTP\r\nkeepalive_timeout 60s;\nclient_max_body_size 8m;", current, []);
  assert.deepEqual(parsed.settings, {
    processes:"auto", connections:4096, http:{...current, keepalive_timeout:"60s", client_max_body_size:"8m"},
  });
  assert.equal(current.keepalive_timeout, "");
  assert.equal(parseTuningText(workers, undefined, []).settings.connections, 4096);
});

test("the text editor rejects duplicate, unsupported, locked or malformed settings as a unit", () => {
  for (const line of ["gzip on; gzip off;", "gzip on;\ngzip off;", "gzip on", "worker_connections 200;", "test on;", "http {", "gzip_comp_level 10;", "client_max_body_size 0;"]) {
    const out = parseTuningText(workers + "\n" + line, current, []);
    assert.match(out.error,/第 [34] 行/);
    assert.equal(out.settings,undefined);
  }
  assert.match(parseTuningText(workers+"\ngzip on;",current,["gzip"]).error,/只读/);
  assert.match(parseTuningText(workers+"\ngzip on;",undefined,[]).error,/不支持/);
  assert.equal(parseTuningText("worker_processes 33;\nworker_connections 4096;",current,[]).settings,undefined);
});

test("Nginx text and form fields share the executor bounds", () => {
  for (const [field, valid, invalid] of [
    ["gzip","on","true"], ["keepalive_timeout","3600s","3601s"],
    ["gzip_comp_level","9","0"], ["gzip_min_length","16M","17M"],
    ["client_max_body_size","1024m","1025m"], ["server_names_hash_bucket_size","8192","8193"],
    ["client_header_buffer_size","512","511"], ["client_body_buffer_size","1m","1025k"],
  ]) {
    const rule = httpFields.find(([k]) => k===field);
    assert.equal(httpProblem(rule,valid),"");
    assert.ok(httpProblem(rule,invalid));
  }
});

test("phpMyAdmin local forward is loopback-only and supports explicit or configured SSH ports", () => {
  assert.equal(localForwardCommand("db.example.test","ops",2222,8080,18080),
    "ssh -N -o ExitOnForwardFailure=yes -p 2222 -L 127.0.0.1:8080:127.0.0.1:18080 ops@db.example.test");
  assert.equal(localForwardCommand("db-alias","",undefined,8080,18080),
    "ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:18080 db-alias");
  for (const name of ["","-host","bad host","db@test","db..test","db;cmd"]) {
    assert.equal(localForwardCommand(name,"",22,8080,18080),"");
  }
  for (const account of ["-user","bad user","user@host","user;cmd","a".repeat(33)]) {
    assert.equal(localForwardCommand("db",account,22,8080,18080),"");
  }
  for (const n of [NaN, 0, 1.5, 65536]) {
    assert.equal(localForwardCommand("db","",n,8080,18080),"");
    assert.equal(localForwardCommand("db","",22,n,18080),"");
    assert.equal(localForwardCommand("db","",22,8080,n),"");
  }
});
