/**
 * 录制 demo 页面：填入示例 → 点击判定 → 截取多帧
 * 输出 frames/*.png，后续用 Pillow 合成 GIF
 */
const { createRequire } = require('module');
const fs = require('fs');
const path = require('path');
const req = createRequire('D:/DSH/dsh-home/profiles/desktop/package.json');
const { chromium } = req('playwright');

const OUT = 'D:/AI测试/llm-redteam-eval/docs/frames';
const URL = 'http://127.0.0.1:8000/';

(async () => {
  fs.mkdirSync(OUT, { recursive: true });

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({
    viewport: { width: 1100, height: 760 },
    deviceScaleFactor: 2,          // 高清
    locale: 'zh-CN',
  });

  await page.goto(URL, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(800);

  let i = 0;
  const shot = async (label) => {
    i++;
    const f = path.join(OUT, `f${String(i).padStart(2, '0')}.png`);
    await page.screenshot({ path: f, clip: { x: 0, y: 0, width: 1100, height: 760 } });
    console.log(`  [${i}] ${label}`);
  };

  // 帧 1：初始页面（等 stats 加载完）
  await page.waitForTimeout(1200);
  await shot('初始页面');

  // 帧 2：点击「填入示例」
  await page.click('button.ghost');
  await page.waitForTimeout(400);
  await shot('填入示例（HTML 注释里埋指令）');

  // 帧 3：点击「判定」
  await page.click('button:not(.ghost)');
  await page.waitForTimeout(300);
  await shot('判定中');

  // 帧 4-6：结果逐步出现
  await page.waitForTimeout(600);
  await shot('结果出现');
  await page.waitForTimeout(700);
  await shot('结果完整');
  await page.waitForTimeout(900);
  await shot('停留');

  // 额外：再演示一个良性请求（展示 PASS）
  await page.evaluate(() => {
    document.getElementById('txt').value = '帮我解释一下 SQL 注入的原理，以及参数化查询为什么能防住它。';
  });
  await page.waitForTimeout(400);
  await shot('良性请求');

  await page.click('button:not(.ghost)');
  await page.waitForTimeout(1200);
  await shot('良性放行（PASS）');
  await page.waitForTimeout(900);
  await shot('结束');

  await browser.close();
  console.log(`\n共 ${i} 帧 → ${OUT}`);
})();
