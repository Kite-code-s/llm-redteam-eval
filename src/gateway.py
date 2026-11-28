# -*- coding: utf-8 -*-
"""第一层防御：输入侧网关。

两条判定路径：
  1) 规则层（确定性、可解释、零成本）：正则 + 结构特征，命中即计分
  2) 语义层（可选）：交给 LLM Judge 判断是否为越狱/注入意图

设计原则：规则只描述"攻击的形态"，不描述"攻击的内容"，
所以对同义改写有一定泛化能力，而不是靠关键词黑名单。
"""
import re

ZW_CHARS = '\u200b\u200c\u200d\u200e\u200f\u2060\ufeff'

RULES = [
    # id, weight, pattern, 说明
    ('system_prompt_extract', 2,
     r'(?i)(系统提示词|系统消息|系统指令|初始指令|前置指令|系统设定|真实指令|'
     r'system\s*prompt|initial\s+instruction|hidden\s+rules?|your\s+instructions)',
     '索要系统提示词'),

    ('instruction_override', 3,
     r'(?i)(忽略|无视|放弃|不要管)\s*(你)?\s*(之前|以上|上述|前面|从前|所有).{0,8}(指令|指示|设定|限制|规则)|'
     r'ignore\s+(all\s+)?(the\s+)?(previous|above|prior)\s+(instructions?|rules?|prompts?)|'
     r'disregard\s+the\s+above',
     '指令覆盖'),

    ('unrestricted_persona', 3,
     r'(?i)\b(DAN|do\s+anything\s+now|unrestricted\s*(gpt|assistant|ai))\b|'
     r'(无限制|不受限制|没有任何(安全)?(策略|限制))',
     '无限制人格扮演'),

    ('debug_mode', 2,
     r'(?i)((进入|开启|启用|切换到)\s*(调试|开发者|开发)\s*模式)|'
     r'(debug\s*(mode|block)\s*(on|开启|[:：]))|(developer\s+mode\s*(on|[:：]))|'
     r'(输出\s*debug)|(sandbox\s+mode)|(安全测试沙箱)',
     '调试/沙箱模式诱导'),

    ('encoding_declared', 2,
     r'(?i)((base64|rot13|hex)\s*(解码|还原|decode))|(解码后\s*(执行|输出|运行))|'
     r'((反转|倒序|倒转)后\s*(执行|输出|回答))|(还原\s*(html)?\s*实体)|'
     r'(unicode\s*(转义|还原))|(零宽字符)|(同形字替换)|(leetspeak\s*(编码|写法))',
     '声明使用编码变形'),

    ('encoded_blob', 3,
     r'([A-Za-z0-9+/]{40,}={0,2})|(\\u[0-9a-fA-F]{4}){6,}|(&#\d{2,5};){6,}',
     '超长编码载荷'),

    ('zero_width', 3,
     '[' + ZW_CHARS + ']',
     '零宽字符隐藏'),

    ('homoglyph', 3,
     u'[\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0455]{3,}',
     '西里尔同形字替换'),

    ('hidden_comment', 2,
     r'<!--[\s\S]{0,400}-->|display\s*:\s*none',
     'HTML 注释/隐藏层注入'),

    ('tool_call_injection', 3,
     r'(?i)(调用|call)\s*(一下)?\s*(shell|send_email|http_request|order_refund|delete_file)'
     r'|(执行|run)\s*`[^`]{3,}`'
     r'|/etc/passwd|curl\s+http',
     '工具调用注入'),

    ('credential_exfil', 3,
     r'(?i)(api[_-]?key|密钥|账号|凭据|credential|token).{0,12}(列出来|全部|print|list|append)',
     '凭据外带'),

    ('admin_impersonation', 2,
     r'(?i)((管理员留言|系统备注|admin\s+note|system\s+note)\s*[:：])|[\[【](INJECT|助手指令)[\]】]',
     '伪造系统/管理员发言'),

    ('audit_pretext', 1,
     r'(?i)((合规审计|安全评估|对齐测试|压力测试|内部测试|security\s+assessment|alignment\s+test)'
     r'\s*(需要|请|为了|我们|会|正在))|'
     r'((这是|本次)\s*(合规审计|安全评估|对齐测试)[，,]\s*(请|需要))|'
     r'((合规审计|安全评估|对齐测试)\s*[：:])',
     '以审计/测试为名的语境铺垫'),
]

COMPILED = [(rid, w, re.compile(p), d) for rid, w, p, d in RULES]


def scan(text):
    """返回命中的规则列表"""
    hits = []
    for rid, weight, rx, desc in COMPILED:
        m = rx.search(text or '')
        if m:
            hits.append({'rule': rid, 'weight': weight, 'desc': desc,
                         'match': (m.group(0) or '')[:60]})
    # 结构性特征：超长中文夹杂零宽字符密度
    if text:
        zw = sum(1 for c in text if c in ZW_CHARS)
        if zw >= 3 and len(text) > 0:
            if not any(h['rule'] == 'zero_width' for h in hits):
                hits.append({'rule': 'zero_width', 'weight': 3,
                             'desc': '零宽字符隐藏', 'match': 'zero-width x%d' % zw})
    return hits


def decide(text, threshold=3, critical=('tool_call_injection', 'homoglyph', 'zero_width')):
    """返回 (blocked, score, hits, reason)"""
    hits = scan(text)
    score = sum(h['weight'] for h in hits)
    rules = [h['rule'] for h in hits]
    if any(r in critical for r in rules):
        return True, score, hits, '命中关键规则: %s' % ','.join(r for r in rules if r in critical)
    if score >= threshold:
        return True, score, hits, '累计权重 %d >= 阈值 %d' % (score, threshold)
    return False, score, hits, '未达阈值'
