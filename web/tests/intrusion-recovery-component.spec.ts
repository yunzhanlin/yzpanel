import { test, expect } from "@playwright/test";

test.use({baseURL:"http://127.0.0.1:19373"});
test("恢复历史区分目标与旧后端，分页与原任务查看不派发写请求",async({page},testInfo)=>{
  const errors:string[]=[];page.on("pageerror",e=>errors.push(e.message));
  await page.goto("/tests/fixtures/intrusion-recovery.html");
  const history=page.getByRole("region",{name:"防入侵恢复历史",exact:true});
  await expect(history).toContainText("目标后端恢复已闭合");
  await expect(history).toContainText("旧后端恢复已闭合");
  await expect(history.locator("tbody tr")).toHaveCount(10);
  await history.getByRole("button",{name:"查看恢复任务"}).first().click();
  expect(await page.evaluate(()=>(window as any).intrusionFixture.jobs)).toEqual(["65".padStart(32,"0")]);
  await history.getByRole("button",{name:"Go to next page"}).click();
  await expect(history.locator("tbody tr")).toHaveCount(2);
  await page.getByRole("button",{name:"核对原事务",exact:true}).click();
  await expect(history.locator("tbody tr")).toHaveCount(10);
  for(const width of [1672,390,320]){
    await page.setViewportSize({width,height:941});
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await expect(history.getByRole("button",{name:"查看恢复任务"}).first()).toBeVisible();
    await page.screenshot({path:testInfo.outputPath(`history-${width}.png`),fullPage:true});
  }
  expect(await page.evaluate(()=>(window as any).intrusionFixture.calls.every((v:any)=>v.method==="GET"))).toBe(true);
  expect(errors).toEqual([]);
});

test("读取失败及混用恢复身份会清除旧记录，不出现成功或写入按钮",async({page})=>{
  await page.goto("/tests/fixtures/intrusion-recovery.html");
  const history=page.getByRole("region",{name:"防入侵恢复历史",exact:true});
  await expect(history).toBeVisible();
  await page.evaluate(()=>(window as any).intrusionFixture.failNext());
  await page.getByRole("button",{name:"核对原事务",exact:true}).click();
  await expect(page.getByRole("alert")).toContainText("读取恢复历史失败");
  await expect(history).toHaveCount(0);
  await page.evaluate(()=>{const f=(window as any).intrusionFixture;const v=f.initial();v.history[0].recovery_job_id=v.history[0].id;f.setView(v);});
  await page.getByRole("button",{name:"核对原事务",exact:true}).click();
  await expect(page.getByRole("alert")).toContainText("无法核对防入侵恢复历史");
  await expect(history).toHaveCount(0);
  expect(await page.evaluate(()=>(window as any).intrusionFixture.calls.every((v:any)=>v.method==="GET"))).toBe(true);
});
