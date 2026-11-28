import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { once } from "node:events";
import { fetchPanelResponse, readJSONResponse } from "../web/src/readJSONResponse.ts";

test("HTML gateway errors give a retry message without leaking the response body", async () => {
  for (const status of [502, 503, 504]) {
    await assert.rejects(readJSONResponse(new Response('<html>private-upstream-detail</html>', { status })), error => {
      assert.match(error.message, new RegExp(`面板服务暂不可用.*HTTP ${status}`));
      assert.doesNotMatch(error.message, /private-upstream-detail|Unexpected|JSON|<html>/); return true;
    });
  }
});
test("actionable backend input, authentication, permission and conflict explanations remain intact", async () => {
  for (const [status, message] of [[400, "输入参数无效"], [401, "密码错误"], [403, "安全校验失败，请刷新页面"], [404, "所选网站不存在"], [409, "入口尚待恢复"], [429, "请求过于频繁，请稍后重试"]])
    await assert.rejects(readJSONResponse(Response.json({ error: message }, { status })), { message });
});
test("JSON service outages never display private executor connection details", async () => {
  for (const status of [502, 503, 504])
    await assert.rejects(readJSONResponse(Response.json({ error: 'Get "http://executor/v1/overview": dial unix /run/private/control.sock: connection refused' }, { status })), {
      message: `面板服务暂不可用（HTTP ${status}），请稍后重试。`,
    });
});
test("successful object and list responses retain the API contract", async () => {
  for (const data of [{ username: "admin", csrf: "fixture" }, [{ id: "fixture" }], []])
    assert.deepEqual(await readJSONResponse(Response.json(data)), data);
});
test("invalid successful responses fail before callers consume fake data", async () => {
  for (const body of ["", "<html>private-body</html>", "null", "42", '"wrong-shape"'])
    await assert.rejects(readJSONResponse(new Response(body)), { message: "服务器响应格式异常，请刷新页面或稍后重试。" });
});
test("empty authentication failures still tell the user to log in", async () => {
  await assert.rejects(readJSONResponse(new Response("", { status: 401 })), { message: "会话已失效，请重新登录。" });
});
test("unexpected error shapes never expose object coercion or raw JSON", async () => {
  for (const error of [null, {}, [], 42, ""]) {
    await assert.rejects(readJSONResponse(Response.json({ error }, { status: 500 })), { message: "服务器请求失败（HTTP 500），请稍后重试。" });
  }
});
test("a subsequent real JSON response succeeds after a transient gateway failure", async () => {
  await assert.rejects(readJSONResponse(new Response("unavailable", { status: 503 })));
  assert.deepEqual(await readJSONResponse(Response.json({ status: "ok" })), { status: "ok" });
});
test("a real local request preserves method, body and error status without retrying a POST", async () => {
  const requests = [];
  const server = createServer(async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk;
    requests.push({ method: request.method, url: request.url, body });
    response.writeHead(503, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ error: "private executor detail" }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = `http://127.0.0.1:${server.address().port}/fixture`;
  try {
    const response = await fetchPanelResponse(url, { method: "POST", body: '{"fixture":true}', signal: AbortSignal.timeout(3000) });
    assert.equal(response.status, 503);
    await assert.rejects(readJSONResponse(response), { message: "面板服务暂不可用（HTTP 503），请稍后重试。" });
    assert.deepEqual(requests, [{ method: "POST", url: "/fixture", body: '{"fixture":true}' }]);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
  await assert.rejects(fetchPanelResponse(url, { signal: AbortSignal.timeout(3000) }), { message: "无法连接面板，请检查网络后重试。" });
});
test("an actual aborted request has a cancellation message", async () => {
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(fetchPanelResponse("http://127.0.0.1:1/", { signal: controller.signal }), { message: "请求已取消，请重新操作。" });
});
