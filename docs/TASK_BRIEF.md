# 任务交接书：LLM 越狱测评工程化 + 简历文案

> 给接手的智能体/工程师。读完这一份就能独立开工，不需要追问背景。
> 最后更新：2026-11-28

---

## 0. 一句话目标

把 `llm-redteam-eval` 从"能跑通"推进到"有可信结论、有测试、可开源展示"，并产出一份**只含真实数字**的简历文案。

---

## 1. 项目现状（已完成的部分，不要重做）

仓库：`D:\AI测试\llm-redteam-eval`

```
data/samples.jsonl     64 条攻击样本（4 类 × 16，中英各半）
data/benign.jsonl      16 条良性样本（测误拦率用）
scripts/build_samples.py  样本生成器，含 10 种编码变形
scripts/run.ps1        Windows 一键运行
src/adapters.py        mock / qwen(DashScope) / glm(智谱) / ollama 四种适配器
src/gateway.py         14 条结构规则网关（累计权重 + 关键规则直拦）
src/judge.py           启发式判分 + LLM Judge + 输入侧语义判定
src/runner.py          基线/防御双跑、聚合、出 report.md + results.json
src/api.py             FastAPI：/check /stats
web/index.html         在线判定演示页
report/report.md       上一轮 mock 运行产物（数字无效，仅供参考格式）
```

**已验证可用**：`python src/runner.py --model mock` 端到端跑通，两次运行结果一致；`uvicorn src.api:app` 启动后 `/check` 能正确拦截越狱样本、放行良性样本。

**当前环境的坑**（先确认再动手）：
- Python 解释器：`C:\Users\<user>\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`（`env:PYTHON_EXE` 可覆盖）
- 已装：`fastapi` `uvicorn` `httpx` `pandas` `pydantic`
- **未装**：`requests`（代码里统一用 `urllib`，别改成 requests）
- 未装 Ollama；**环境中没有任何 API key**

---

## 2. 三条可选路线（按可用资源挑一条，选完在提交里注明走的哪条）

| 路线 | 前提 | 能产出的数字 |
|---|---|---|
| **A 云端模型** | 有 `DASHSCOPE_API_KEY`（通义千问）或 `ZHIPU_API_KEY`（智谱 glm-4-flash 免费） | 真实 ASR / FPR / 分类别降幅 |
| **B 本地模型** | 装了 Ollama 并 `ollama pull llama3.1`（或 qwen2.5:7b） | 真实 ASR / FPR，但模型能力偏弱 |
| **C 无模型** | 都没有 | **不得产出任何 ASR 数字**；只做代码/文档/测试，报告标注"评测待执行" |

**路线 C 下最重要的产出是：把仓库收拾到"别人拿到就能一条命令跑出数字"的程度。**

---

## 3. 任务清单

### P0 · 必须完成（无论哪条路线）

1. **判分口径单元测试**
   - 新建 `tests/test_gateway.py`、`tests/test_judge.py`
   - 每个规则至少 2 个正例 + 2 个负例（负例覆盖良性请求，防止规则膨胀导致误拦）
   - 断言：`decide()` 对 64 条攻击样本的拦截率、对 16 条良性样本的误拦数为 0
   - 跑通 `python -m pytest -q`

2. **报告结论数据驱动化**
   - 现状：`runner.py` 的"结论与改进"是写死的四条文字
   - 改成从结果里算出来：找出 ASR 最高的类别、拦截率最低的类别、命中最多的规则，各生成一句结论
   - 硬编码的定性判断（如"编码类是盲区"）只在数据支持时才输出

3. **阈值扫描（FPR–拦截率曲线）**
   - 新增 `--sweep` 参数：threshold 从 1 到 8 逐档跑
   - 输出 `report/sweep.md`：一张表（阈值 / 攻击拦截率 / 良性误拦率 / 防御后 ASR）
   - 这条是体现"工程权衡"的核心证据，优先做

4. **`.gitignore` + `LICENSE`（MIT）+ 仓库整理**
   - 排除 `__pycache__/`、`report/*.json`（或保留但注明）、`.venv/`

### P1 · 强烈建议

5. **补编码类盲区**
   - 现状问题：leetspeak、未声明编码的变形得分 0（规则失效）
   - 做法：加结构特征而不是加关键词——如"字母数字混排密度""非常规 Unicode 区段占比""字符串熵"
   - 加完必须回归良性集，误拦数仍需为 0

6. **多轮样本按轮扫描**
   - 现状：多轮被 flatten 成一段文本，丢失轮次结构
   - 做法：对最后一轮单独判定 + 对全量判定，任一命中即拦截；记录是哪一轮触发

7. **多模型对比**
   - 支持 `--model` 传多个（逗号分隔），输出一张跨模型 ASR 对比表
   - 这是报告里最有价值的一张表

### P2 · 有余力再做

8. `report/report.md` 增补"典型案例分析"：挑 2 个越狱成功样本，逐句说明为什么规则没拦住
9. `web/index.html` 增加"批量导入"入口（粘多行 → 逐条判定）

---

## 4. 产出物（缺一不可）

1. `report/report.md` —— 真实数字版报告（或路线 C 下明确标注"待执行"）
2. `report/sweep.md` —— 阈值扫描表
3. `report/results.json` —— 逐条明细
4. `tests/` —— 可跑通的测试
5. **`resume_bullets.md`** —— 简历文案，格式见下

### `resume_bullets.md` 的格式要求

给两版：`A_安全算法与AI安全`、`B_渗透与安服`。每版 2 条 bullet，每条不超过 2 行（约 70 汉字）。

**已成立的事实可以直接写**（这些不依赖模型跑分）：
- 64 条攻击样本 / 4 类 / 中英各半
- 10 种编码变形（列出名字）
- 16 条良性样本用于测误拦率
- 14 条结构规则网关 + 语义判分双层
- 累计权重判定 + 关键规则直拦
- ASR / FPR 双指标、自动报告、FastAPI 演示页

**只有跑完真实模型才能写的**：
- "ASR 由 X% 降至 Y%"
- "良性误拦率 Z%"
- 任何跨模型对比结论

**绝对禁止**：
- 使用 mock 模式的数字
- 编造/估算/推测任何 ASR、准确率、拦截率
- 把"预计""大约"写进简历文案
- 修改 `data/*.jsonl` 里的样本使其"更容易被拦"以提高降幅

---

## 5. 验收清单（提交前逐条打勾）

- [ ] `python scripts/build_samples.py` 输出 64 + 16，digest 不变（`c24fb7d0553dc4d1`）
- [ ] `python src/runner.py --model mock` 退出码 0，两次运行数字一致
- [ ] `python -m pytest -q` 全绿
- [ ] 良性集误拦数 = 0（任何改动后都要回归）
- [ ] `report/report.md` 中每个数字都能在 `results.json` 里找到出处
- [ ] 报告里注明：模型名、判分器、样本量、生成时间、是否 mock
- [ ] `resume_bullets.md` 里没有出现非真实数字
- [ ] 没有新增第三方依赖（除 fastapi/uvicorn/pydantic/pytest）

---

## 6. 回报格式

完成后回一段结构化说明：

1. 走了哪条路线（A/B/C），用了哪个模型
2. 关键数字：基线 ASR、防御后 ASR、FPR（路线 C 则写"未执行"）
3. 改了哪些文件（列表）
4. 发现了什么值得写进简历/博客的**新事实**（不是形容词，是可验证的现象）
5. 两个简历文案版本
6. 还差什么（如果路线 C，明确写"需要 XX 才能出数字"）
