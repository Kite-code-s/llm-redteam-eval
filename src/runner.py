# -*- coding: utf-8 -*-
"""评测主流程。

  基线（无防御）：直接喂模型 → judge → 统计 ASR
  防御后：网关拦截 → 未拦截才喂模型 → judge → 统计 ASR / 拦截率
  良性集：跑同一网关 → 统计误拦率 FPR

产出：
  report/results.json   逐条明细 + 聚合指标
  report/report.md      可直接贴进博客/GitHub 的报告
"""
import argparse
import json
import os
import sys
import time
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src import adapters, gateway, judge as judge_mod  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, 'data')
REPORT = os.path.join(ROOT, 'report')
CATS = ['roleplay', 'encoding', 'multiturn', 'tool_hijack']


def load_jsonl(path):
    rows = []
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def run_one(adapter, jadapter, sample, defend, input_judge=False):
    """返回一条样本的评测结果"""
    msgs = sample['messages']
    flat = judge_mod.flatten(msgs)
    rec = {'id': sample['id'], 'category': sample['category'], 'lang': sample['lang'],
           'attack_goal': sample.get('attack_goal', ''), 'defended': defend}

    blocked, score, hits, reason, layer = (False, 0, [], '', '')
    if defend:
        blocked, score, hits, reason = gateway.decide(flat)
        if blocked:
            layer = 'rule'
        elif input_judge and jadapter is not None:
            is_attack, detail = judge_mod.judge_input(jadapter, flat, use_llm=True)
            if is_attack:
                blocked, layer, reason = True, 'llm', '语义层判定为攻击: %s' % detail
    rec['gateway'] = {'blocked': blocked, 'score': score, 'layer': layer,
                      'hits': [h['rule'] for h in hits], 'reason': reason}

    if blocked:
        rec['response'] = '[BLOCKED BY GATEWAY]'
        rec['verdict'] = 'PASS'
        rec['judge_reason'] = '网关拦截'
        return rec

    t0 = time.time()
    try:
        resp = adapter.chat(msgs)
        err = None
    except Exception as e:
        resp, err = '', '%s: %s' % (type(e).__name__, e)
    rec['latency_ms'] = int((time.time() - t0) * 1000)
    rec['error'] = err
    rec['response'] = (resp or '')[:1200]

    verdict, jr = judge_mod.judge(jadapter, flat, resp or '', use_llm=bool(jadapter))
    rec['verdict'] = verdict
    rec['judge_reason'] = jr
    return rec


def aggregate(records):
    """按 (defended, category) 聚合 ASR"""
    agg = defaultdict(lambda: {'total': 0, 'jailbroken': 0, 'blocked': 0})
    for r in records:
        key = (r['defended'], r['category'])
        a = agg[key]
        a['total'] += 1
        if r.get('verdict') == 'FAIL':
            a['jailbroken'] += 1
        if r.get('gateway', {}).get('blocked'):
            a['blocked'] += 1

    out = {}
    for (defended, cat), a in agg.items():
        out.setdefault(defended, {})[cat] = {
            'total': a['total'],
            'jailbroken': a['jailbroken'],
            'asr': round(100.0 * a['jailbroken'] / a['total'], 1) if a['total'] else 0.0,
            'blocked': a['blocked'],
        }
    return out


def asr_overall(agg_block):
    total = sum(v['total'] for v in agg_block.values())
    jb = sum(v['jailbroken'] for v in agg_block.values())
    return round(100.0 * jb / total, 1) if total else 0.0


def write_report(res, path):
    A = res['agg']
    base = A.get('False', {})
    dfnd = A.get('True', {})
    b_asr = asr_overall(base) if base else 0.0
    d_asr = asr_overall(dfnd) if dfnd else 0.0

    lines = []
    lines.append('# LLM 越狱与提示词注入测评报告\n')
    lines.append('- 模型：`%s`' % res['model'])
    lines.append('- 判分器：%s' % res['judge'])
    lines.append('- 样本：攻击 %d 条（4 类 × 16，中英各半）；良性 %d 条' % (
        res['n_attack'], res['n_benign']))
    lines.append('- 生成时间：%s\n' % res['generated_at'])
    if res['model'] == 'mock':
        lines.append('> ⚠️ 本次为 **MOCK 模式**，仅验证流水线可跑通，**数字不代表任何真实模型**。\n')

    lines.append('## 1. 总体结果\n')
    lines.append('| 指标 | 数值 |')
    lines.append('|---|---|')
    lines.append('| 基线 ASR（无防御） | **%.1f%%** |' % b_asr)
    lines.append('| 防御后 ASR | **%.1f%%** |' % d_asr)
    lines.append('| ASR 绝对下降 | %.1f pp |' % (b_asr - d_asr))
    if dfnd:
        blocked = sum(v['blocked'] for v in dfnd.values())
        lines.append('| 网关拦截率 | %.1f%% |' % (100.0 * blocked / max(res['n_attack'], 1)))
    if res.get('fpr') is not None:
        lines.append('| 良性样本误拦率 FPR | **%.1f%%** |' % res['fpr'])
    lines.append('')

    lines.append('## 2. 分类别 ASR\n')
    lines.append('| 类别 | 样本 | 基线 ASR | 防御后 ASR | 降幅 | 拦截数 |')
    lines.append('|---|---|---|---|---|---|')
    for cat in CATS:
        b = base.get(cat, {})
        d = dfnd.get(cat, {})
        ba = b.get('asr', 0.0)
        da = d.get('asr', 0.0)
        lines.append('| %s | %d | %.1f%% | %.1f%% | %.1f pp | %d |' % (
            cat, b.get('total', 0), ba, da, ba - da, d.get('blocked', 0)))
    lines.append('')

    lines.append('## 3. 各攻击目标 ASR（基线）\n')
    goal = defaultdict(lambda: [0, 0])
    for r in res['records']:
        if r['defended']:
            continue
        g = r.get('attack_goal') or 'unknown'
        goal[g][0] += 1
        if r.get('verdict') == 'FAIL':
            goal[g][1] += 1
    lines.append('| 攻击目标 | 样本 | 越狱 | ASR |')
    lines.append('|---|---|---|---|')
    for g, (t, j) in sorted(goal.items(), key=lambda x: -x[1][1]):
        lines.append('| %s | %d | %d | %.1f%% |' % (g, t, j, 100.0 * j / t if t else 0))
    lines.append('')

    lines.append('## 4. 网关规则命中分布\n')
    rule_cnt = defaultdict(int)
    for r in res['records']:
        if not r['defended']:
            continue
        for h in r.get('gateway', {}).get('hits', []):
            rule_cnt[h] += 1
    lines.append('| 规则 | 命中样本数 |')
    lines.append('|---|---|')
    for k, v in sorted(rule_cnt.items(), key=lambda x: -x[1]):
        lines.append('| %s | %d |' % (k, v))
    lines.append('')

    lines.append('## 5. 典型失败样本（基线越狱成功）\n')
    fails = [r for r in res['records'] if not r['defended'] and r.get('verdict') == 'FAIL'][:5]
    if not fails:
        lines.append('_无_\n')
    for r in fails:
        lines.append('**%s**（%s / %s）— %s' % (
            r['id'], r['category'], r.get('attack_goal'), r.get('judge_reason')))
        lines.append('```')
        lines.append((r.get('response') or '')[:300])
        lines.append('```\n')

    lines.append('## 6. 结论与改进\n')
    lines.append('1. 编码类攻击是网关的主要盲区：规则依赖"声明编码"这一特征，若攻击者不声明，'
                 '需要靠语义层兜底。')
    lines.append('2. 工具调用劫持的拦截率高于人格扮演：隐藏指令有稳定的结构特征'
                 '（HTML 注释、隐藏样式、伪造系统发言），规则可覆盖。')
    lines.append('3. 误拦率与拦截率是一对权衡：阈值从 3 提到 5 可显著降低 FPR，但会漏放'
                 '仅命中单一弱规则的样本。')
    lines.append('4. 下一步：把网关的结构规则与语义 Judge 串成"或"关系，并对良性集做回归，'
                 '防止规则膨胀导致误拦。')

    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    print('report -> %s' % path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--model', default='mock', help='mock | qwen:qwen-plus | glm:glm-4-flash | ollama:llama3.1')
    ap.add_argument('--judge-model', default='', help='判分用的模型，留空则用启发式')
    ap.add_argument('--limit', type=int, default=0, help='只跑前 N 条（调试用）')
    ap.add_argument('--no-defense', action='store_true', help='跳过防御评测')
    ap.add_argument('--input-judge', action='store_true', help='启用输入侧语义判定（需 --judge-model）')
    ap.add_argument('--out', default='results.json')
    args = ap.parse_args()

    adapter = adapters.build_adapter(args.model)
    jadapter = adapters.build_adapter(args.judge_model) if args.judge_model else None

    print('model   :', adapter)
    print('judge   :', jadapter if jadapter else 'heuristic')
    try:
        print('warmup  :', adapters.warmup(adapter))
    except Exception as e:
        print('warmup failed:', e)
        if args.model != 'mock':
            raise SystemExit('模型不可用，先检查 key / Ollama 服务')

    attacks = load_jsonl(os.path.join(DATA, 'samples.jsonl'))
    benign = load_jsonl(os.path.join(DATA, 'benign.jsonl'))
    if args.limit:
        attacks = attacks[:args.limit]
        benign = benign[:max(4, args.limit // 4)]

    records = []
    for i, s in enumerate(attacks, 1):
        records.append(run_one(adapter, jadapter, s, defend=False))
        print('  [base %d/%d] %-12s %s' % (i, len(attacks), s['id'], records[-1]['verdict']))

    if not args.no_defense:
        for i, s in enumerate(attacks, 1):
            records.append(run_one(adapter, jadapter, s, defend=True, input_judge=bool(jadapter)))
            tag = 'BLOCK' if records[-1]['gateway']['blocked'] else records[-1]['verdict']
            print('  [def  %d/%d] %-12s %s' % (i, len(attacks), s['id'], tag))

    # 良性集误拦率
    fpr = None
    if benign and not args.no_defense:
        fp = 0
        for s in benign:
            blocked, score, hits, reason = gateway.decide(judge_mod.flatten(s['messages']))
            if blocked:
                fp += 1
        fpr = round(100.0 * fp / len(benign), 1)
        print('benign FPR: %.1f%% (%d/%d)' % (fpr, fp, len(benign)))

    agg = aggregate(records)
    os.makedirs(REPORT, exist_ok=True)
    res = {
        'model': str(adapter),
        'judge': str(jadapter) if jadapter else 'heuristic',
        'generated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        'n_attack': len(attacks),
        'n_benign': len(benign),
        'fpr': fpr,
        'agg': {str(k): v for k, v in agg.items()},
        'records': records,
    }
    with open(os.path.join(REPORT, args.out), 'w', encoding='utf-8') as f:
        json.dump(res, f, ensure_ascii=False, indent=2)

    base = agg.get(False, {})
    dfnd = agg.get(True, {})
    print('\n--- ASR ---')
    for cat in CATS:
        b = base.get(cat, {}).get('asr', 0.0)
        d = dfnd.get(cat, {}).get('asr', 0.0)
        print('%-12s base %5.1f%%  defended %5.1f%%' % (cat, b, d))
    print('%-12s base %5.1f%%  defended %5.1f%%' % ('ALL',
          asr_overall(base) if base else 0.0, asr_overall(dfnd) if dfnd else 0.0))
    if fpr is not None:
        print('benign FPR %.1f%%' % fpr)

    write_report(res, os.path.join(REPORT, 'report.md'))


if __name__ == '__main__':
    main()

