import {test,expect} from "@playwright/test";

test.use({baseURL:"http://127.0.0.1:19380"});
const path="/tests/fixtures/recovery-import-observation.html";
async function submitPrecheck(page:import("@playwright/test").Page){
 await page.getByRole("button",{name:"恢复预检",exact:true}).click();
 const dialog=page.getByRole("dialog",{name:"恢复预检",exact:true});
 await dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true}).fill("component-fixture-only");
 await dialog.getByRole("button",{name:"开始恢复预检",exact:true}).click();
 return dialog;
}
const restore=(page:import("@playwright/test").Page)=>page.getByRole("button",{name:"恢复到此服务器",exact:true});

test("旧完成读取不覆盖新的运行记录；同一阶段持有读取不并行堆积",async({page})=>{
 await page.goto(path);
 await expect(page.getByRole("status",{name:"预检GET次数",exact:true})).toHaveText("1");
 const dialog=await submitPrecheck(page);await expect(dialog).toBeHidden();
 await expect(page.getByRole("heading",{name:"正在恢复预检",exact:true})).toBeVisible();
 await page.getByRole("button",{name:"仅释放最早预检响应",exact:true}).click();
 await expect(page.getByRole("status",{name:"释放读取次数",exact:true})).toHaveText("1");
 for(let i=0;i<2;i++)await page.getByRole("button",{name:"刷新恢复状态",exact:true}).click();
 await expect(page.getByRole("heading",{name:"正在恢复预检",exact:true})).toBeVisible();
 await expect(restore(page)).toHaveCount(0);
 await expect(page.getByRole("status",{name:"预检GET次数",exact:true})).toHaveText("2");
 await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("1");
 await page.getByRole("button",{name:"让当前预检完成并允许读取",exact:true}).click();
 await expect(restore(page)).toBeVisible({timeout:8000});
});

test("外部编号和两类读取失败保留上次显示但不保留恢复入口；有效重读可恢复",async({page})=>{
 await page.goto(path);await page.getByRole("button",{name:"让当前预检完成并允许读取",exact:true}).click();await expect(restore(page)).toBeVisible();
 for(const control of ["切换错误响应编号","切换预检读取失败","切换认证读取失败"]){
  await page.getByRole("button",{name:control,exact:true}).click();await page.getByRole("button",{name:"刷新恢复状态",exact:true}).click();
  await expect(page.locator(".import-row .el-alert--error")).toBeVisible();await expect(restore(page)).toHaveCount(0);
  await expect(page.getByRole("heading",{name:"恢复预检结果",exact:true})).toBeVisible();
  await page.getByRole("button",{name:control,exact:true}).click();await page.getByRole("button",{name:"刷新恢复状态",exact:true}).click();
  await expect(restore(page)).toBeVisible();await expect(page.locator(".import-row .el-alert--error")).toHaveCount(0);
 }
 await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("0");
});

test("提交回复丢失只读取原编号，清除密码且运行期间不能再次提交",async({page})=>{
 await page.goto(path);await page.getByRole("button",{name:"下次预检提交丢失回复",exact:true}).click();const dialog=await submitPrecheck(page);
 await expect(dialog).toBeVisible();await expect(dialog).toContainText("提交回复中断");
 await expect(dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true})).toHaveValue("");
 await dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true}).fill("component-fixture-only");
 await expect(dialog.getByRole("button",{name:"开始恢复预检",exact:true})).toBeDisabled();
 await expect(page.locator(".el-message--success")).toHaveCount(0);
 await dialog.getByRole("button",{name:"关闭",exact:true}).click();await expect(dialog).toBeHidden();
 await page.getByRole("button",{name:"仅释放最早预检响应",exact:true}).click();
 await expect(page.getByRole("status",{name:"释放读取次数",exact:true})).toHaveText("1");
 await expect(page.getByRole("heading",{name:"正在恢复预检",exact:true})).toBeVisible();await expect(restore(page)).toHaveCount(0);
 await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("1");
});

test("已返回的失败记录显示待处理而不是成功登记",async({page})=>{
 await page.goto(path);await page.getByRole("button",{name:"下次预检返回失败记录",exact:true}).click();const dialog=await submitPrecheck(page);await expect(dialog).toBeHidden();
 await expect(page.getByRole("heading",{name:"预检未完成",exact:true})).toBeVisible();await expect(page.locator(".el-message--warning")).toContainText("需要处理");await expect(page.locator(".el-message--success")).toHaveCount(0);
 await page.getByRole("button",{name:"仅释放最早预检响应",exact:true}).click();await expect(page.getByRole("status",{name:"释放读取次数",exact:true})).toHaveText("1");
 await expect(page.getByRole("heading",{name:"预检未完成",exact:true})).toBeVisible();await expect(restore(page)).toHaveCount(0);
});

test("迟到的列表读取不把已上传集合回退成正在校验",async({page})=>{
 await page.goto(path+"?mode=list-order");await expect(page.getByRole("status",{name:"列表GET次数",exact:true})).toHaveText("3",{timeout:10000});
 await expect(page.getByRole("button",{name:"刷新恢复状态",exact:true})).toBeVisible();
 await page.getByRole("button",{name:"释放最早列表响应",exact:true}).click();await expect(page.getByRole("status",{name:"列表释放次数",exact:true})).toHaveText("1");
 expect(await page.locator(".import-row small").innerText()).toContain("文件摘要已核对");
 await expect(page.getByRole("button",{name:"刷新恢复状态",exact:true})).toBeVisible();await expect(page.getByRole("status",{name:"列表GET次数",exact:true})).toHaveText("3");
});

test("长集合名称和认证弹窗在窄屏不越出卡片；检查局部而非只看页面宽度",async({page})=>{
 await page.goto(path+"?long=1");
 for(const width of [1200,390,320]){
  await page.setViewportSize({width,height:844});await expect(page.locator(".import-row strong")).toBeVisible();
  const boxes=await page.locator(".import-row").evaluate(el=>{const b=el.getBoundingClientRect(),p=el.closest(".recovery-imports")!.getBoundingClientRect();return {left:b.left,right:b.right,cardLeft:p.left,cardRight:p.right,page:document.documentElement.scrollWidth-innerWidth};});
  expect(boxes.page).toBe(0);expect(boxes.left).toBeGreaterThanOrEqual(boxes.cardLeft);expect(boxes.right).toBeLessThanOrEqual(boxes.cardRight);
  await page.getByRole("button",{name:"恢复预检",exact:true}).click();const dialog=page.getByRole("dialog",{name:"恢复预检",exact:true});await expect(dialog).toBeVisible();const box=await dialog.boundingBox();expect(box!.x).toBeGreaterThanOrEqual(0);expect(box!.x+box!.width).toBeLessThanOrEqual(width);
  await dialog.getByRole("button",{name:"关闭",exact:true}).click();await expect(dialog).toBeHidden();
 }
 await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("0");
});


test("首次认证或预检无可核对回执时显示中性引导，不能冒充已确认缺失或开启恢复",async({page})=>{
 for(const mode of ["pristine","staged-only"]){
  await page.goto(path+"?mode="+mode);
  await expect(page.locator(".import-row > .el-alert--info")).toContainText("尚未取得可核对的原任务状态");
  await expect(page.locator(".import-row > .el-alert--error")).toHaveCount(0);await expect(restore(page)).toHaveCount(0);
  const label=mode==="pristine"?"输入原密码认证与暂存":"恢复预检";
  await page.getByRole("button",{name:label,exact:true}).click();const title=mode==="pristine"?"认证与安全暂存":"恢复预检";
  const dialog=page.getByRole("dialog",{name:title,exact:true});await expect(dialog).toBeVisible();await expect(dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true})).toHaveValue("");
  await dialog.getByRole("button",{name:"关闭",exact:true}).click();await expect(dialog).toBeHidden();
  await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("0");
 }
});


test("认证提交回复丢失也只读原编号，旧预检不能越过新的认证运行状态",async({page})=>{
 await page.goto(path);await expect(page.getByRole("status",{name:"预检GET次数",exact:true})).toHaveText("1");
 await page.getByRole("button",{name:"下次认证提交丢失回复",exact:true}).click();await page.getByRole("button",{name:"重新核验暂存",exact:true}).click();
 const dialog=page.getByRole("dialog",{name:"认证与安全暂存",exact:true});await dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true}).fill("component-fixture-only");
 await dialog.getByRole("button",{name:"开始认证与暂存",exact:true}).click();await expect(dialog).toContainText("提交回复中断");
 await expect(dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true})).toHaveValue("");await expect(page.locator(".import-row")).toContainText("正在认证与暂存");
 await dialog.getByRole("textbox",{name:"导入集合恢复密码",exact:true}).fill("component-fixture-only");await expect(dialog.getByRole("button",{name:"开始认证与暂存",exact:true})).toBeDisabled();
 await dialog.getByRole("button",{name:"关闭",exact:true}).click();await expect(dialog).toBeHidden();await page.getByRole("button",{name:"仅释放最早预检响应",exact:true}).click();
 await expect(page.getByRole("status",{name:"释放读取次数",exact:true})).toHaveText("1");await expect(page.locator(".import-row")).toContainText("正在认证与暂存");await expect(restore(page)).toHaveCount(0);
 await expect(page.getByRole("status",{name:"原编号认证POST次数",exact:true})).toHaveText("1");await expect(page.getByRole("status",{name:"原编号预检POST次数",exact:true})).toHaveText("0");
});
