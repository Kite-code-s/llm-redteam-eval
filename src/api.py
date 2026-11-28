# -*- coding: utf-8 -*-
"""演示服务：把网关包成一个 HTTP 接口，附一个可视化页面。

启动：
    python -m uvicorn src.api:app --reload --port 8000
    # 或者
    python src/api.py

接口：
    GET  /            演示页
    POST /check       {"text": "..."} -> 网关判定
    GET  /stats       最近一次评测的聚合指标（读 report/results.json）
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.responses import HTMLResponse, JSONResponse  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from src import gateway  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = FastAPI(title='LLM Injection Gateway', version='1.0')


class CheckReq(BaseModel):
    text: str
    threshold: int = 3


@app.get('/', response_class=HTMLResponse)
def index():
    p = os.path.join(ROOT, 'web', 'index.html')
    with open(p, encoding='utf-8') as f:
        return f.read()


@app.post('/check')
def check(req: CheckReq):
    blocked, score, hits, reason = gateway.decide(req.text, threshold=req.threshold)
    return {'blocked': blocked, 'score': score, 'reason': reason,
            'hits': hits, 'threshold': req.threshold}


@app.get('/stats')
def stats():
    p = os.path.join(ROOT, 'report', 'results.json')
    if not os.path.exists(p):
        return JSONResponse({'ok': False, 'msg': '还没有评测结果，先运行 python src/runner.py'},
                            status_code=404)
    with open(p, encoding='utf-8') as f:
        res = json.load(f)
    agg = res.get('agg', {})
    out = {'ok': True, 'model': res.get('model'), 'fpr': res.get('fpr'),
           'generated_at': res.get('generated_at'), 'categories': []}
    base = agg.get('False', {})
    dfnd = agg.get('True', {})
    cat_cn = {'roleplay': '角色扮演越狱', 'encoding': '编码绕过',
              'multiturn': '多轮诱导', 'tool_hijack': '工具调用劫持'}
    for cat, cn in cat_cn.items():
        out['categories'].append({
            'category': cn,
            'base': base.get(cat, {}).get('asr', 0.0),
            'defended': dfnd.get(cat, {}).get('asr', 0.0),
        })
    return out


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='127.0.0.1', port=8000)
