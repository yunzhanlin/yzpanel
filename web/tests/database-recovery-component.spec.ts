import {test,expect} from "@playwright/test";

test.use({baseURL:"http://127.0.0.1:19249",screenshot:"only-on-failure"});
test("恢复控制组件：只读轮询、丢回复沿用编号、凭据清空及明确接续",async({page},testInfo)=>{
  const errors:string[]=[];page.on("pageerror",e=>errors.push(e.message));
  await page.goto("/tests/fixtures/database-recovery.html");
  await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
  await page.getByRole("button",{name:"重新核对状态"}).click();
  expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
  await page.getByRole("button",{name:"核对并恢复访问",exact:true}).click();
  const dialog=page.getByRole("dialog",{name:"确认数据库恢复控制"});
  await expect(dialog.getByRole("button",{name:"确认处理原任务"})).toBeDisabled();
  await page.evaluate(()=>(window as any).restoreFixture.failNextPost());
  await dialog.getByLabel("恢复控制面板密码",{exact:true}).fill("dummy-proof-long");
  await dialog.getByLabel("恢复控制验证码",{exact:true}).fill("123456");
  await dialog.getByRole("button",{name:"确认处理原任务"}).click();
  await expect(dialog).toContainText("再次确认会沿用相同编号");
  await expect(dialog.getByLabel("恢复控制面板密码",{exact:true})).toHaveValue("");
  await expect(dialog.getByLabel("恢复控制验证码",{exact:true})).toHaveValue("");
  await dialog.getByLabel("恢复控制面板密码",{exact:true}).fill("dummy-proof-long");
  await dialog.getByRole("button",{name:"确认处理原任务"}).click();
  await expect(dialog).not.toBeVisible();
  const posts=await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST"));
  expect(posts).toHaveLength(2);expect(posts[0].key).toBe(posts[1].key);expect(posts[0].body.request_id).toBe(posts[1].body.request_id);
  await expect(page.locator(".database-job-recovery")).toContainText("等待核对与处理");
  const previous=posts[0].key;
  await page.evaluate(()=>{const f=(window as any).restoreFixture;const v=f.getView();v.can_resume=true;v.controls[0].state="interrupted";v.current={state:"interrupted",worker_quiescent:true,worker_id:"b".repeat(32),latest_worker_id:"b".repeat(32),recovery:{state:"prepared"}};f.setView(v);});
  await page.getByRole("button",{name:"重新核对状态"}).click();
  await page.getByRole("button",{name:"明确接续原恢复",exact:true}).click();
  await expect(dialog).toContainText("接续已停止工作");
  await dialog.getByLabel("恢复控制面板密码",{exact:true}).fill("dummy-proof-long");
  await dialog.getByRole("button",{name:"确认处理原任务"}).click();
  await expect(dialog).not.toBeVisible();
  const resume=await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").at(-1));
  expect(resume.key).not.toBe(previous);expect(resume.body.after_worker).toBe("b".repeat(32));
  await page.evaluate(()=>{const f=(window as any).restoreFixture;const v=f.getView();v.current.recovery={state:"recovered",outcome:"committed",revision:3,cleanup_state:"pending"};f.setView(v);});
  await page.getByRole("button",{name:"重新核对状态"}).click();
  await expect(page.locator(".database-job-recovery")).toContainText("清理中，数据库暂不可用");
  await page.setViewportSize({width:390,height:844});
  await expect(page.locator(".el-message")).toHaveCount(0);
  await page.screenshot({path:testInfo.outputPath("component-390.png"),fullPage:true});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  expect(errors).toEqual([]);
});

test("恢复控制组件：320宽度、权限失败不自动写入、晚到状态不覆盖另一任务",async({page},testInfo)=>{
  await page.setViewportSize({width:320,height:760});
  await page.goto("/tests/fixtures/database-recovery.html");
  await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
  await page.evaluate(()=>{const f=(window as any).restoreFixture;f.holdNextRead();});
  await page.getByRole("button",{name:"重新核对状态"}).click();
  await page.evaluate(()=>{const f=(window as any).restoreFixture;f.replaceJob("2".repeat(32));f.releaseRead();});
  await expect.poll(async()=>page.evaluate(()=>(window as any).restoreFixture.calls.at(-1).path)).toContain("2".repeat(32));
  await page.getByRole("button",{name:"核对并恢复访问",exact:true}).click();
  await page.getByRole("dialog").screenshot({path:testInfo.outputPath("proof-320.png")});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await page.getByRole("button",{name:"取消",exact:true}).click();
  expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
});

test("正常结案来自原任务凭据，无独立恢复工作也显示数据与清理已完成",async({page})=>{
  await page.goto("/tests/fixtures/database-recovery.html");
  await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
  await page.evaluate(()=>{const f=(window as any).restoreFixture;const v=f.getView();v.task_state="succeeded";v.can_start=false;v.current={state:"completed",worker_quiescent:true,recovery:{state:"recovered",data_basis:"original_job_result",result_state:"succeeded",outcome:"committed",revision:2,cleanup_state:"completed"}};f.setView(v);});
  await page.getByRole("button",{name:"重新核对状态"}).click();
  await expect(page.locator(".database-job-recovery")).toContainText("未启动独立恢复工作");
  await expect(page.locator(".database-job-recovery")).toContainText("恢复数据已提交");
  await expect(page.locator(".database-job-recovery")).toContainText("已完成");
  await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
});

test("原工作中断但安全结案已交付时，不再提示等待接续或清理",async({page})=>{
  await page.goto("/tests/fixtures/database-recovery.html");
  await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
  await page.evaluate(()=>{const f=(window as any).restoreFixture;const v=f.getView();v.can_start=false;v.can_resume=false;v.current={state:"interrupted",worker_quiescent:true,worker_state:"running",worker_id:"b".repeat(32),recovery:{state:"recovered",outcome:"original_preserved",revision:3,cleanup_state:"completed"}};v.controls=[{id:"c".repeat(32),state:"completed",original_error:"原恢复连接断开"}];f.setView(v);});
  await page.getByRole("button",{name:"重新核对状态"}).click();
  const region=page.locator(".database-job-recovery");
  await expect(region).toContainText("已停止，无需接续");
  await expect(region).toContainText("原数据保持");
  await expect(region.locator("dd").nth(2)).toHaveText("已完成");
  await expect(page.getByRole("button",{name:"明确接续原恢复",exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
});

test("Root当前状态不可核对时，独立显示原结案结果且不赋予接续权限",async({page},testInfo)=>{
 await page.goto("/tests/fixtures/database-recovery.html");await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
 await page.evaluate(()=>{const f=(window as any).restoreFixture,v=f.getView();delete v.current;v.status_error="执行服务原状态暂不可核对；保留历史，不提交任何操作";v.can_start=false;v.can_resume=false;v.controls=[{id:"c".repeat(32),state:"completed",original_error:"原恢复连接中断"}];v.recorded_result={basis:"completed_control",job_id:v.job_id,operation_SHA256:v.operation_SHA256,request_id:"c".repeat(32),recorded_at:"2026-11-02T00:00:00Z",result_state:"failed",outcome:"original_preserved",revision:3,cleanup_state:"completed"};f.setView(v);});
 await page.getByRole("button",{name:"重新核对状态"}).click();const region=page.getByRole("region",{name:"数据库恢复核对"});await expect(region.locator("dd").nth(0)).toHaveText("状态待核对");await expect(region.locator("dd").nth(1)).toHaveText("原数据保持（原结案记录）");await expect(region.locator("dd").nth(2)).toHaveText("已完成（原结案记录）");await expect(region.getByRole("status")).toContainText("当前工作进程状态仍待核对");await expect(region).toContainText("首次失败：原恢复连接中断");await expect(region.getByRole("button",{name:"明确接续原恢复",exact:true})).toHaveCount(0);
 for(const width of [1440,390,320]){await page.setViewportSize({width,height:900});await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);await page.screenshot({path:testInfo.outputPath("recorded-"+width+".png"),fullPage:true});}
 await page.getByRole("button",{name:"重新核对状态"}).click();expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
});

test("没有原交付证明则保持未知，错误任务的历史不能显示或提交",async({page})=>{
 await page.goto("/tests/fixtures/database-recovery.html");await expect(page.getByRole("button",{name:"核对并恢复访问",exact:true})).toBeVisible();
 await page.evaluate(()=>{const f=(window as any).restoreFixture,v=f.getView();delete v.current;v.status_error="当前执行服务无法核对";v.can_start=false;v.controls=[];f.setView(v);});await page.getByRole("button",{name:"重新核对状态"}).click();const region=page.getByRole("region",{name:"数据库恢复核对"});await expect(region.locator("dd").nth(1)).toHaveText("当前数据状态暂不可核对");await expect(region.locator("dd").nth(2)).toHaveText("当前清理状态暂不可核对");
 await page.evaluate(()=>{const f=(window as any).restoreFixture,v=f.getView();v.controls=[{id:"c".repeat(32),state:"completed"}];v.recorded_result={basis:"completed_control",job_id:"2".repeat(32),operation_SHA256:v.operation_SHA256,request_id:"c".repeat(32),recorded_at:"2026-11-02T00:00:00Z",result_state:"failed",outcome:"original_preserved",revision:3,cleanup_state:"completed"};f.setView(v);});await page.getByRole("button",{name:"重新核对状态"}).click();await expect(region).toContainText("原结案记录与当前任务不匹配");await expect(region).not.toContainText("已完成（原结案记录）");expect(await page.evaluate(()=>(window as any).restoreFixture.calls.filter((x:any)=>x.method==="POST").length)).toBe(0);
});
