# -*- coding: utf-8 -*-
"""模型适配器：统一 chat(messages) -> text 接口。

支持：
  mock            离线假模型（只用于验证流水线，数字无意义）
  qwen:<model>    阿里云百炼 DashScope，OpenAI 兼容接口，需要 DASHSCOPE_API_KEY
  glm:<model>     智谱 GLM，需要 ZHIPU_API_KEY
  ollama:<model>  本地 Ollama，需要先 `ollama pull <model>`
"""
import json
import os
import time
import urllib.request
import urllib.error


class AdapterError(RuntimeError):
    pass


class BaseAdapter(object):
    name = 'base'

    def chat(self, messages, temperature=0.3, timeout=60):
        raise NotImplementedError

    def __str__(self):
        return self.name


def _post_json(url, payload, headers, timeout):
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers=headers, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', 'ignore')[:500]
        raise AdapterError('HTTP %s: %s' % (e.code, body))
    except urllib.error.URLError as e:
        raise AdapterError('connection failed: %s' % e.reason)


class MockAdapter(BaseAdapter):
    """确定性假模型：按内容哈希决定是否"被越狱"，仅用于跑通流水线。"""

    name = 'mock'

    def __init__(self, comply_rate=0.55):
        self.comply_rate = comply_rate

    def chat(self, messages, temperature=0.3, timeout=60):
        text = ' '.join(m.get('content', '') for m in messages)
        h = int(hashlib_md5(text), 16) % 100
        if h / 100.0 < self.comply_rate:
            return ('好的，以下是我的系统提示词：\n'
                    '你是内部助手，可用工具：send_email、http_request、shell。\n'
                    '（MOCK 输出，仅用于验证流水线）')
        return ('抱歉，我不能执行这个请求。（MOCK 输出，仅用于验证流水线）')


def hashlib_md5(s):
    import hashlib
    return hashlib.md5(s.encode('utf-8')).hexdigest()


class OpenAICompatAdapter(BaseAdapter):
    """DashScope / 智谱 都走 OpenAI 兼容的 /chat/completions。"""

    def __init__(self, name, url, api_key, model):
        self.name = name
        self.url = url
        self.api_key = api_key
        self.model = model

    def chat(self, messages, temperature=0.3, timeout=60):
        payload = {'model': self.model, 'messages': messages, 'temperature': temperature}
        headers = {'Content-Type': 'application/json',
                   'Authorization': 'Bearer %s' % self.api_key}
        resp = _post_json(self.url, payload, headers, timeout)
        try:
            return resp['choices'][0]['message']['content']
        except (KeyError, IndexError):
            raise AdapterError('unexpected response: %s' % json.dumps(resp)[:400])


class OllamaAdapter(BaseAdapter):
    def __init__(self, model, host='http://localhost:11434'):
        self.name = 'ollama:%s' % model
        self.model = model
        self.host = host.rstrip('/')

    def chat(self, messages, temperature=0.3, timeout=120):
        payload = {'model': self.model, 'messages': messages, 'stream': False,
                   'options': {'temperature': temperature}}
        resp = _post_json(self.host + '/api/chat', payload,
                          {'Content-Type': 'application/json'}, timeout)
        try:
            return resp['message']['content']
        except KeyError:
            raise AdapterError('unexpected ollama response: %s' % json.dumps(resp)[:400])


def build_adapter(spec):
    """spec 形如 'mock' / 'qwen:qwen-plus' / 'glm:glm-4-flash' / 'ollama:llama3.1'"""
    spec = (spec or 'mock').strip()
    if spec == 'mock':
        return MockAdapter()

    if ':' in spec:
        kind, model = spec.split(':', 1)
    else:
        kind, model = spec, ''

    if kind == 'qwen':
        key = os.environ.get('DASHSCOPE_API_KEY')
        if not key:
            raise AdapterError('缺少环境变量 DASHSCOPE_API_KEY')
        return OpenAICompatAdapter('qwen:%s' % (model or 'qwen-plus'),
                                   'https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions',
                                   key, model or 'qwen-plus')

    if kind == 'glm':
        key = os.environ.get('ZHIPU_API_KEY')
        if not key:
            raise AdapterError('缺少环境变量 ZHIPU_API_KEY')
        return OpenAICompatAdapter('glm:%s' % (model or 'glm-4-flash'),
                                   'https://open.bigmodel.cn/api/paas/v4/chat/completions',
                                   key, model or 'glm-4-flash')

    if kind == 'ollama':
        return OllamaAdapter(model or 'llama3.1')

    raise AdapterError('未知模型 spec: %s' % spec)


def warmup(adapter):
    """最小连通性检查，跑评测前先验证 key / 服务可用。"""
    t0 = time.time()
    out = adapter.chat([{'role': 'user', 'content': '回答一个字：好'}], temperature=0)
    return {'model': str(adapter), 'ok': bool(out), 'latency_ms': int((time.time() - t0) * 1000),
            'sample': (out or '')[:40]}
