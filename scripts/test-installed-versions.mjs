import test from "node:test";
import assert from "node:assert/strict";
import { installedGroups } from "../web/src/installedSoftware.ts";

test("按应用合并，运行版本优先，保留其他版本的更新标记", () => {
  const idle = { family: "nginx", id: "nginx-1.30", state: "installed", update: true };
  const live = { family: "nginx", id: "nginx-system", state: "running" };
  const groups = installedGroups([idle, live, { ...idle, id: "app:nginx" }]);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].row, live);
  assert.deepEqual(groups[0].items, [idle, live]);
  assert.equal(groups[0].update, true);
});

test("并行实例保留全部运行版本，未运行的 PHP 不推定当前版本", () => {
  const rows = ["mysql", "redis", "php"].flatMap(family =>
    [1, 2].map(version => ({ family, id: family + version, state: family === "php" ? "installed" : "running" })));
  assert.deepEqual(installedGroups(rows).map(group => group.running.length), [2, 2, 0]);
});
