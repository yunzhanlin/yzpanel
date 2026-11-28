import assert from "node:assert/strict";
import { test } from "node:test";
import { securityReadSummary } from "../web/src/securityReadState.ts";

const base = { loading: false, settled: true, gaps: [], count: 0, kind: "advice" };
test("before first read and during refresh never assert a confirmed empty result", () => {
  for (const state of [{ settled: false }, { loading: true }, { loading: true, count: 3 }]) {
    const result = securityReadSummary({ ...base, ...state });
    assert.equal(result.incomplete, true);
    assert.match(result.header, /待检查|读取中/);
    assert.match(result.detail, /尚未确认/);
  }
});
test("partial and total source failure cannot become normal or zero alerts", () => {
  for (const kind of ["advice", "alerts"]) for (const gaps of [["SSH"], ["防火墙", "SSH", "证书", "登录记录", "网站扫描", "Fail2ban"]]) {
    const result = securityReadSummary({ ...base, kind, gaps });
    assert.equal(result.incomplete, true);
    assert.equal(result.header, "检查不完整");
    for (const gap of gaps) assert.ok(result.detail.includes(gap));
    assert.doesNotMatch(result.header + result.title + result.detail, /正常|暂无告警|未发现/);
  }
});
test("known findings remain visible but incomplete coverage is explicit", () => {
  const result = securityReadSummary({ ...base, count: 2, gaps: ["网站扫描结果未完成"] });
  assert.equal(result.header, "2 项 · 检查不完整");
  assert.match(result.detail, /已读取的结果仍可查看/);
});
test("never scanned sites cannot imply complete coverage", () => {
  assert.equal(securityReadSummary({ ...base, gaps: ["网站尚未执行扫描"] }).incomplete, true);
});
test("a confirmed complete empty read has scoped advice and alerts", () => {
  assert.equal(securityReadSummary(base).header, "暂无建议");
  assert.equal(securityReadSummary({ ...base, kind: "alerts" }).header, "暂无告警");
  assert.equal(securityReadSummary(base).incomplete, false);
  assert.match(securityReadSummary(base).title, /当前检查项/);
  assert.equal(securityReadSummary({ ...base, count: 4 }).header, "4 项");
});
