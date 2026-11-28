import { test, expect } from "@playwright/test";

test.use({baseURL:"http://127.0.0.1:19376"});

test("内存等待保留原编号和原密码入口，不显示成功提示或另建任务",async({page})=>{
  const errors:string[]=[];page.on("pageerror",e=>errors.push(e.message));
  await page.goto("/tests/fixtures/recovery-export-memory.html");
  const region=page.getByRole("region",{name:"恢复集合",exact:true});
  await expect(region).toContainText("等待可用内存");
  await expect(region).toContainText("384 MiB");
  await expect(region.getByRole("button",{name:"创建恢复集合",exact:true})).toBeDisabled();
  const open=async()=>{await region.getByRole("button",{name:"输入原密码继续",exact:true}).click();return page.getByRole("dialog",{name:"继续原恢复集合",exact:true});};
  let dialog=await open();
  const password=dialog.getByRole("textbox",{name:"恢复集合密码",exact:true});
  await expect(password).toHaveValue("");
  await expect(dialog.getByRole("combobox",{name:"恢复集合控制备份",exact:true})).toBeDisabled();
  await expect(dialog.getByRole("checkbox")).toBeDisabled();
  await password.fill("private-fixture-password");
  await dialog.getByRole("button",{name:"继续原任务",exact:true}).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator(".el-message--warning")).toContainText("384 MiB");
  await expect(page.locator(".el-message--success")).toHaveCount(0);
  dialog=await open();
  await expect(dialog.getByRole("textbox",{name:"恢复集合密码",exact:true})).toHaveValue("");
  await dialog.getByRole("button",{name:"取消",exact:true}).click();
  await expect(dialog).toBeHidden();
  expect(await page.evaluate(()=>(window as any).exportMemoryFixture.calls.filter((v:any)=>v.method==="POST").map((v:any)=>v.path))).toEqual([`/backups/recovery-exports/${"4".repeat(32)}/resume`]);
  // This running result is a constructed UI response, not a KDF success.
  await page.evaluate(()=>(window as any).exportMemoryFixture.setMode("running"));
  dialog=await open();
  await dialog.getByRole("textbox",{name:"恢复集合密码",exact:true}).fill("private-fixture-password");
  await dialog.getByRole("button",{name:"继续原任务",exact:true}).click();
  await expect(dialog).toBeHidden();
  await expect(region).toContainText("正在生成");
  await expect(region).toContainText("核对控制备份");
  await expect(region.locator(".export-error")).toHaveCount(0);
  expect(await page.evaluate(()=>(window as any).exportMemoryFixture.calls.filter((v:any)=>v.method==="POST").map((v:any)=>v.path))).toEqual(Array(2).fill(`/backups/recovery-exports/${"4".repeat(32)}/resume`));
  expect(errors).toEqual([]);
});

test("中断任务的内存提示和继续弹窗在桌面及窄屏保持可见",async({page},testInfo)=>{
  const errors:string[]=[];page.on("pageerror",e=>errors.push(e.message));
  await page.goto("/tests/fixtures/recovery-export-memory.html");
  const region=page.getByRole("region",{name:"恢复集合",exact:true});
  await expect(region).toContainText("等待可用内存");
  await page.evaluate(()=>(window as any).exportMemoryFixture.setInterrupted());
  await region.getByRole("button",{name:"刷新",exact:true}).click();
  await expect(region).toContainText("需要继续");
  for(const width of [1672,390,320]){
    await page.setViewportSize({width,height:941});
    await expect(region).toContainText("等待可用内存");
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await page.screenshot({path:testInfo.outputPath(`memory-wait-${width}.png`),fullPage:true,animations:"disabled"});
    await region.getByRole("button",{name:"输入原密码继续",exact:true}).click();
    const dialog=page.getByRole("dialog",{name:"继续原恢复集合",exact:true});
    await expect(dialog).toBeVisible();
    // Visibility alone permits an ancestor with zero opacity. Wait for the
    // actual rendered transition chain before accepting modal screenshots.
    await expect.poll(()=>dialog.evaluate(el=>{
      for(let node:Element|null=el;node;node=node.parentElement){
        const style=getComputedStyle(node);
        if(style.opacity!=="1" || style.visibility==="hidden" || node.getAnimations().some(v=>v.playState==="running")) return false;
      }
      return true;
    })).toBe(true);
    await expect(dialog.getByRole("button",{name:"继续原任务",exact:true})).toBeDisabled();
    const box=await dialog.boundingBox();expect(box).not.toBeNull();expect(box!.x).toBeGreaterThanOrEqual(0);expect(box!.x+box!.width).toBeLessThanOrEqual(width);
    await page.screenshot({path:testInfo.outputPath(`memory-dialog-${width}.png`),fullPage:true,animations:"disabled"});
    await dialog.getByRole("button",{name:"取消",exact:true}).click();
    await expect(dialog).toBeHidden();
  }
  expect(await page.evaluate(()=>(window as any).exportMemoryFixture.calls.every((v:any)=>v.method==="GET"))).toBe(true);
  expect(errors).toEqual([]);
});
