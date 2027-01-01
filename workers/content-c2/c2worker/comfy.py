"""Local ComfyUI client for the owner-approved illustration model (STYLE.md section 2): FLUX 3 Image Klein bf16 with the
official prompt upsampler (Qwen3.5 9B, TextGenerate + BFL system prompt), 16 steps, euler/simple, cfg 1,
ModelSamplingFlux shift ln(16), empty negative, generated at 2432x1280.

* loopback only: the API origin must be http://127.0.0.1:<port>; a ComfyUI started by the worker gets
  --listen 127.0.0.1 and nothing else is ever contacted (no proxy from the environment)
* VRAM order (text first, then images): the caller unloads the text model before start() and re-warms it after stop();
  stop() asks ComfyUI to free its models and then ends only the process this client started
* the image is read back through /view (never by guessing paths); prompts and upsampler captions stay on the PC
"""
import json
import math
import os
import re
import subprocess
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

MODEL = {'unet': 'flux3-image-klein-bf16.safetensors', 'clip': 'qwen3vl_4b_bf16.safetensors',
         'upsampler': 'qwen3.5_9b_flux3_prompt_upsampler_bf16.safetensors', 'vae': 'flux3-klein\\flux2-vae.safetensors'}
WIDTH, HEIGHT, STEPS, CFG, SAMPLER, SCHEDULER = 2432, 1280, 16, 1.0, 'euler', 'simple'
SHIFT = math.log(16.0)
DEFAULT_ROOT = Path(r'C:/AI/ComfyUI_windows_portable')
DEFAULT_WORKFLOW = Path(r'C:/AI/flux3-klein-dl/workflows/flux3_klein_bf16_t2i.json')
TEXTGEN_NODE, SYSTEM_NODE = 111, 114
REQUIRED_NODES = ('TextGenerate', 'PreviewAny', 'CLIPLoader', 'UNETLoader', 'ModelSamplingFlux', 'EmptyFlux2LatentImage',
                  'KSampler', 'VAEDecode', 'SaveImage')


class ComfyError(Exception):
    pass


def _official(workflow, node_id):
    w = json.loads(Path(workflow).read_text(encoding='utf-8'))
    for g in w['definitions']['subgraphs']:
        for n in g['nodes']:
            if n['id'] == node_id:
                return n['widgets_values']
    raise ComfyError('workflow node %d not found' % node_id)


def textgen_inputs(info, workflow):
    """The official TextGenerate widget values (node 111) mapped to the API input names of this ComfyUI."""
    v = _official(workflow, TEXTGEN_NODE)
    spec = info['TextGenerate']['input']
    sub = spec['required']['sampling_mode'][1]['options'][0]
    names = list(sub['inputs']['required']) + list(sub['inputs'].get('optional', {}))
    if sub['key'] != 'on' or v[2] != 'on' or names != ['temperature', 'top_k', 'top_p', 'min_p', 'repetition_penalty', 'seed',
                                                         'presence_penalty']:
        raise ComfyError('TextGenerate inputs changed')
    out = {'max_length': v[1], 'sampling_mode': 'on'}
    out.update({'sampling_mode.' + k: x for k, x in zip(names, v[3:10])})
    out.update({'thinking': v[10], 'use_default_template': v[11], 'mtp': v[12]})
    return out


def graph(prompt, seed, upsampler_seed, system_prompt, textgen, prefix='cyberdat-c2/img', upsampler=True):
    """The official FLUX 3 Klein graph. upsampler=False: the prompt goes to the text encoder as it is (no Qwen
    TextGenerate node, no caption)."""
    tg = dict(textgen, **{'sampling_mode.seed': upsampler_seed})
    g = {
        '1': {'class_type': 'CLIPLoader', 'inputs': {'clip_name': MODEL['upsampler'], 'type': 'flux3', 'device': 'default'}},
        '2': {'class_type': 'TextGenerate', 'inputs': {**tg, 'clip': ['1', 0], 'system_prompt': system_prompt, 'prompt': prompt}},
        '3': {'class_type': 'PreviewAny', 'inputs': {'source': ['2', 0]}},
        '10': {'class_type': 'UNETLoader', 'inputs': {'unet_name': MODEL['unet'], 'weight_dtype': 'default'}},
        '11': {'class_type': 'CLIPLoader', 'inputs': {'clip_name': MODEL['clip'], 'type': 'flux3', 'device': 'default'}},
        '12': {'class_type': 'VAELoader', 'inputs': {'vae_name': MODEL['vae']}},
        '13': {'class_type': 'ModelSamplingFlux', 'inputs': {'model': ['10', 0], 'max_shift': SHIFT, 'base_shift': SHIFT,
                                                             'width': WIDTH, 'height': HEIGHT}},
        '14': {'class_type': 'CLIPTextEncode', 'inputs': {'clip': ['11', 0], 'text': ['2', 0]}},
        '15': {'class_type': 'CLIPTextEncode', 'inputs': {'clip': ['11', 0], 'text': ''}},
        '16': {'class_type': 'EmptyFlux2LatentImage', 'inputs': {'width': WIDTH, 'height': HEIGHT, 'batch_size': 1}},
        '17': {'class_type': 'KSampler', 'inputs': {'model': ['13', 0], 'positive': ['14', 0], 'negative': ['15', 0],
                                                    'latent_image': ['16', 0], 'seed': seed, 'steps': STEPS, 'cfg': CFG,
                                                    'sampler_name': SAMPLER, 'scheduler': SCHEDULER, 'denoise': 1.0}},
        '18': {'class_type': 'VAEDecode', 'inputs': {'samples': ['17', 0], 'vae': ['12', 0]}},
        '19': {'class_type': 'SaveImage', 'inputs': {'images': ['18', 0], 'filename_prefix': prefix}},
    }
    if not upsampler:
        for k in ('1', '2', '3'):
            del g[k]
        g['14']['inputs']['text'] = prompt
    return g


class Comfy:
    def __init__(self, port=8188, root=DEFAULT_ROOT, workflow=DEFAULT_WORKFLOW, log_dir=None, start_timeout=240,
                 image_timeout=600, sleep=time.sleep, monotonic=time.monotonic, upsampler=True):
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            raise ComfyError('port')
        self.api = 'http://127.0.0.1:%d' % port
        self.upsampler = bool(upsampler)
        self.port = port
        self.root = Path(root)
        self.workflow = Path(workflow)
        self.log_dir = Path(log_dir) if log_dir else None
        self.start_timeout = start_timeout
        self.image_timeout = image_timeout
        self.sleep = sleep
        self.monotonic = monotonic
        self.proc = None
        self._log = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._textgen = None
        self._system = None

    # ------------------------------------------------------------------ HTTP (loopback only)
    def _call(self, path, data=None, timeout=60, raw=False):
        req = urllib.request.Request(self.api + path, data=json.dumps(data).encode('utf-8') if data is not None else None,
                                     headers={'Content-Type': 'application/json'})
        with self._opener.open(req, timeout=timeout) as r:
            body = r.read()
        return body if raw else json.loads(body)

    def alive(self):
        try:
            self._call('/system_stats', timeout=3)
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------ lifecycle
    def start(self):
        """Use a running loopback ComfyUI or start the portable one on 127.0.0.1. Returns seconds until ready."""
        t0 = self.monotonic()
        if not self.alive():
            exe = self.root / 'python_embeded' / 'python.exe'
            if not exe.is_file():
                raise ComfyError('ComfyUI not installed')
            args = [str(exe), '-s', str(self.root / 'ComfyUI' / 'main.py'), '--windows-standalone-build',
                    '--disable-auto-launch',  # the line above alone opens a browser tab at every start
                    '--listen', '127.0.0.1', '--port', str(self.port)]
            out = subprocess.DEVNULL
            if self.log_dir is not None:
                self.log_dir.mkdir(parents=True, exist_ok=True)
                self._log = open(self.log_dir / 'comfyui.log', 'ab')
                out = self._log
            flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            env = {k: v for k, v in os.environ.items() if k.upper() not in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY')}
            self.proc = subprocess.Popen(args, cwd=str(self.root), stdout=out, stderr=subprocess.STDOUT, creationflags=flags, env=env)
            while not self.alive():
                if self.proc.poll() is not None:
                    raise ComfyError('ComfyUI exited during start-up')
                if self.monotonic() - t0 > self.start_timeout:
                    raise ComfyError('ComfyUI did not start in time')
                self.sleep(2)
        info = self._call('/object_info', timeout=120)
        missing = [n for n in REQUIRED_NODES if n not in info]
        if missing:
            raise ComfyError('missing nodes: ' + ', '.join(missing))
        self._textgen = textgen_inputs(info, self.workflow)
        self._system = _official(self.workflow, SYSTEM_NODE)[0]
        return self.monotonic() - t0

    def free(self):
        try:
            self._call('/free', {'unload_models': True, 'free_memory': True}, timeout=30)
        except Exception:
            pass

    def stop(self):
        """Free the models; end the process only if this client started it."""
        self.free()
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=30)
            self.proc = None
        if self._log is not None:
            self._log.close()
            self._log = None

    # ------------------------------------------------------------------ generation
    def generate(self, prompt, seed, upsampler_seed):
        """One image (PNG bytes from /view) and the upsampler caption."""
        if self._textgen is None:
            raise ComfyError('not started')
        g = graph(prompt, seed, upsampler_seed, self._system, self._textgen, upsampler=self.upsampler)
        r = self._call('/prompt', {'prompt': g, 'client_id': str(uuid.uuid4())})
        if r.get('node_errors'):
            raise ComfyError('node errors')
        pid = r['prompt_id']
        t0 = self.monotonic()
        while True:
            h = self._call('/history/' + urllib.parse.quote(pid))
            if pid in h and h[pid].get('status', {}).get('completed') is not None:
                h = h[pid]
                break
            if self.monotonic() - t0 > self.image_timeout:
                raise ComfyError('image timeout')
            self.sleep(1)
        if h['status'].get('status_str') != 'success' or '19' not in h['outputs']:
            raise ComfyError('generation failed')
        img = h['outputs']['19']['images'][0]
        if not re.fullmatch(r'[\w.-]+\.png', img['filename']):
            raise ComfyError('unexpected file name')
        q = urllib.parse.urlencode({'filename': img['filename'], 'subfolder': img.get('subfolder', ''), 'type': img.get('type', 'output')})
        data = self._call('/view?' + q, raw=True, timeout=120)
        caption = ''.join(h['outputs'].get('3', {}).get('text', []) or [])
        return data, caption
