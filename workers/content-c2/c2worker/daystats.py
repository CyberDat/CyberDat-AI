"""Daily job statistics for the week of real flow (`python -m c2worker stats --day [YYYY-MM-DD]`, evening Telegram).

serve appends one line per finished step to job-stats.jsonl in the data directory (StepRunner.run_step -> record):
times, job id, attempt, statuses, codes, model names and the scenario path only. Never evidence, article text, titles,
tokens or secrets. Lines older than KEEP_DAYS are dropped when a new claim is written.

Events (key 'ev'):
  claim     a job was handed out (not a repeated claim)                 precheck
  generate  generation finished (generated / failed)                    status, ms, model, backup, fallback_reason,
                                                                        scenario_path, code, stage, rules
  verify    local checks and the VPS pre-check                          verdict, code, stage, precheck, repairs
  done      submit / fail acknowledged (or held, not sent)              route, code, server_code, disposition, version
  error     a job step ended with an error (lease lost, VPS faults...)  step, code

The day of an attempt is the local day of its claim; all later events of that attempt count for it.
"""
import json
import os
import statistics
import time
from pathlib import Path

STATS_FILE = 'job-stats.jsonl'
KEEP_DAYS = 60
MAIN_MODEL = 'gemma4:31b'
JOB_STEPS = ('claim', 'generate', 'verify', 'submit', 'fail')


def _append(root, line, now):
    path = Path(root) / STATS_FILE
    with open(path, 'a', encoding='utf-8') as f:
        f.write(json.dumps(line, ensure_ascii=False, sort_keys=True) + '\n')
    if line.get('ev') == 'claim':
        _prune(path, now)


def _prune(path, now):
    cut = now - KEEP_DAYS * 86400
    rows = load(path.parent)
    if rows and rows[0].get('at', 0) < cut:
        tmp = path.with_name(path.name + '.tmp')
        tmp.write_text(''.join(json.dumps(r, ensure_ascii=False, sort_keys=True) + '\n' for r in rows
                               if r.get('at', 0) >= cut), encoding='utf-8')
        os.replace(tmp, path)


def load(root):
    rows = []
    try:
        with open(Path(root) / STATS_FILE, encoding='utf-8') as f:
            for raw in f:
                try:
                    r = json.loads(raw)
                except ValueError:
                    continue          # a line cut by a crash is skipped
                if isinstance(r, dict) and isinstance(r.get('at'), int):
                    rows.append(r)
    except OSError:
        pass
    return rows


def _rule_codes(findings):
    """[(field, finding)] or {field: count} -> sorted rule codes (the finding code only, never its text)."""
    out = set()
    for item in findings or []:
        if isinstance(item, (list, tuple)) and len(item) > 1:
            code = item[1] if isinstance(item[1], str) else (item[1] or {}).get('code') if isinstance(item[1], dict) else None
            if code:
                out.add(str(code).split(':')[0].strip()[:60])
    return sorted(out)


def event(name, status, out, extra=None):
    """The stats line for a finished step, or None (not a job step, a repeat, no_job)."""
    if name not in JOB_STEPS or not isinstance(out, dict) or out.get('repeated'):
        return None
    job, attempt = out.get('job_id'), out.get('attempt')
    extra = extra or {}
    if status != 200:
        if name == 'claim':
            return None              # no job was handed out (warming, pending, stop requested)
        err = out.get('error') or {}
        return {'ev': 'error', 'step': name, 'code': err.get('code'), 'job': job or extra.get('job'),
                'attempt': attempt or extra.get('attempt')}
    if name == 'claim':
        if out.get('status') != 'claimed':
            return None
        return {'ev': 'claim', 'job': job, 'attempt': attempt, 'precheck': out.get('precheck'),
                'assessment': out.get('assessment')}
    if name == 'generate':
        if out.get('status') == 'not_run':
            return None
        model = out.get('model')
        return {'ev': 'generate', 'job': job, 'attempt': attempt, 'status': out.get('status'),
                'ms': extra.get('ms', out.get('duration_ms')), 'model': model,
                'backup': bool(model) and model != MAIN_MODEL, 'fallback_reason': out.get('fallback_reason'),
                'scenario_path': extra.get('scenario_path'), 'code': out.get('code'), 'stage': out.get('stage'),
                'rules': extra.get('rules') or []}
    if name == 'verify':
        pre = out.get('precheck') or {}
        return {'ev': 'verify', 'job': job, 'attempt': attempt, 'verdict': out.get('verdict'), 'code': out.get('code'),
                'stage': out.get('stage'), 'precheck': pre.get('state'), 'precheck_code': pre.get('code'),
                'repairs': pre.get('repairs') or 0}
    return {'ev': 'done', 'job': job, 'attempt': attempt, 'route': out.get('route'), 'code': out.get('code'),
            'server_code': out.get('server_code'), 'disposition': out.get('disposition'),
            'version': out.get('version'), 'server_state': out.get('server_state')}


def record(root, name, status, out, extra=None, now=None):
    """Called by serve after every step. Never raises (statistics must never break a step)."""
    try:
        line = event(name, status, out, extra)
        if line is None or root is None:
            return None
        now = int(now if now is not None else time.time())
        line['at'] = now
        _append(root, line, now)
        return line
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- report
def day_of(ts, localtime=time.localtime):
    return time.strftime('%Y-%m-%d', localtime(ts))


def attempts(rows, day, localtime=time.localtime):
    """{(job, attempt): {claim, generate, verify, done, errors}} for attempts claimed on the local day."""
    out, last = {}, {}
    for r in rows:
        key = (r.get('job'), r.get('attempt'))
        if key[1] is None:                 # error answers carry no attempt: the latest claim of that job
            key = (key[0], last.get(key[0]))
        if r['ev'] == 'claim':
            last[key[0]] = key[1]
            if day_of(r['at'], localtime) == day:
                out[key] = {'claim': r, 'errors': []}
            else:
                out.pop(key, None)     # the same id claimed another day belongs to that day
            continue
        a = out.get(key)
        if a is None:
            continue
        if r['ev'] == 'error':
            a['errors'].append(r)
        else:
            a[r['ev']] = r
    return out


def outcome(a):
    """accepted / refused / held / lost / in_progress / error for one attempt."""
    d = a.get('done')
    if d:
        if d.get('route') == 'complete' and d.get('version') is not None:
            return 'accepted'
        if d.get('route') == 'fail':
            return 'refused'
        if d.get('disposition') == 'not_sent':
            return 'held'
        return 'system_error'
    codes = {e.get('code') for e in a['errors']}
    if any(c and ('LEASE' in c or c == 'JOB_CLOSED') for c in codes):
        return 'lost'
    if a['errors']:
        return 'error'
    return 'in_progress'


def _mmss(ms):
    s = int(round((ms or 0) / 1000))
    return '%d:%02d' % (s // 60, s % 60)


def summary(rows, day, localtime=time.localtime):
    att = attempts(rows, day, localtime)
    s = {'day': day, 'claimed': len(att), 'outcomes': {}, 'refusals': [], 'scenario': {}, 'backup': [],
         'generation_ms': [], 'total_s': [], 'repairs': 0, 'jobs': [], 'auto': 0}
    for (job, attempt), a in sorted(att.items(), key=lambda kv: kv[1]['claim']['at']):
        o = outcome(a)
        auto = a['claim'].get('assessment') == 'automatic'
        s['auto'] += auto
        s['outcomes'][o] = s['outcomes'].get(o, 0) + 1
        g, v, d = a.get('generate') or {}, a.get('verify') or {}, a.get('done') or {}
        if g.get('scenario_path'):
            s['scenario'][g['scenario_path']] = s['scenario'].get(g['scenario_path'], 0) + 1
        if g.get('backup'):
            s['backup'].append({'job': job, 'attempt': attempt, 'model': g.get('model'), 'why': g.get('fallback_reason')})
        if g.get('ms'):
            s['generation_ms'].append(g['ms'])
        if d:
            s['total_s'].append(d['at'] - a['claim']['at'])
        s['repairs'] += v.get('repairs') or 0
        code = None
        if o == 'refused':
            code = d.get('code') or v.get('code') or g.get('code')
            detail = v.get('precheck_code') or ', '.join(g.get('rules') or [])
            s['refusals'].append({'job': job, 'attempt': attempt, 'code': code, 'server_code': d.get('server_code'),
                                  'stage': v.get('stage') or g.get('stage'), 'detail': detail or None})
        elif o in ('held', 'lost', 'error', 'system_error'):
            code = d.get('server_code') or (a['errors'][-1].get('code') if a['errors'] else None)
        s['jobs'].append({'job': job, 'attempt': attempt, 'outcome': o, 'code': code,
                          'claimed': time.strftime('%H:%M', localtime(a['claim']['at'])),
                          'generation': _mmss(g.get('ms')) if g.get('ms') else None,
                          'model': g.get('model'), 'scenario': g.get('scenario_path'), 'auto': auto})
    return s


def sleep_cancellations(root, day, localtime=time.localtime):
    """Wake sessions of the day that did not put the PC to sleep, from wake-history.jsonl (wake.py):
    [{'at': 'HH:MM', 'reasons': [...]}] (owner 20.12: the reason goes to the evening statistics, not to Telegram on its
    own)."""
    import json
    from pathlib import Path
    out = []
    path = Path(root) / 'wake-history.jsonl'
    if not path.is_file():
        return out
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        at = rec.get('started_at')
        if not at or day_of(at, localtime) != day or rec.get('will_sleep') or rec.get('test'):
            continue
        out.append({'at': time.strftime('%H:%M', localtime(at)), 'reasons': rec.get('sleep_blockers') or ['сон выключен']})
    return out


def _sleep_line(s):
    return 'сон отменён: ' + '; '.join('%s — %s' % (c['at'], ', '.join(c['reasons'])) for c in s['sleep_cancelled'])


def _stats_line(values, fmt):
    if not values:
        return '—'
    return 'медиана %s, макс %s' % (fmt(statistics.median(values)), fmt(max(values)))


OUTCOME_RU = {'accepted': 'принято', 'refused': 'отклонено', 'held': 'удержано (не отправлено)', 'lost': 'аренда потеряна',
              'error': 'ошибка шага', 'system_error': 'сбой VPS', 'in_progress': 'в работе'}


def report(s):
    """The full report for the console (Russian, like the other owner-facing texts)."""
    o = s['outcomes']
    lines = ['C2 статистика за %s (по местному времени взятия)' % s['day'],
             'взято: %d; принято: %d; отклонено: %d' % (s['claimed'], o.get('accepted', 0), o.get('refused', 0))]
    other = ['%s: %d' % (OUTCOME_RU[k], n) for k, n in sorted(o.items()) if k not in ('accepted', 'refused')]
    if other:
        lines.append('прочее: ' + '; '.join(other))
    if s.get('auto'):
        lines.append('автоматически оценённых тем (auto-assessed): %d из %d' % (s['auto'], s['claimed']))
    for r in s['refusals']:
        lines.append('  отклонено #%s a%s: %s%s%s%s' % (
            r['job'], r['attempt'], r['code'] or '?', ' (VPS %s)' % r['server_code'] if r['server_code'] else '',
            ', этап ' + r['stage'] if r['stage'] else '', '; правила: ' + r['detail'] if r['detail'] else ''))
    lines.append('путь сценария: ' + (', '.join('%s %d' % kv for kv in sorted(s['scenario'].items())) or '—'))
    lines.append('резервная модель: %d из %d генераций%s' % (
        len(s['backup']), len(s['generation_ms']),
        ''.join(' [#%s a%s %s: %s]' % (b['job'], b['attempt'], b['model'], b['why'] or '?') for b in s['backup'])))
    lines.append('генерация: ' + _stats_line(s['generation_ms'], _mmss))
    lines.append('от взятия до ответа VPS: ' + _stats_line(s['total_s'], lambda x: _mmss(x * 1000)))
    lines.append('исправлений после проверки VPS: %d' % s['repairs'])
    if s.get('sleep_cancelled'):
        lines.append(_sleep_line(s))
    for j in s['jobs']:
        lines.append('  #%s a%s %s %s%s%s%s' % (
            j['job'], j['attempt'], j['claimed'], OUTCOME_RU[j['outcome']], ' ' + j['code'] if j['code'] else '',
            ', генерация ' + j['generation'] if j['generation'] else '',
            ', ' + j['model'] if j['model'] else '') + (' [auto-assessed]' if j.get('auto') else ''))
    return '\n'.join(lines)


def telegram_text(s):
    """The short evening message."""
    o = s['outcomes']
    lines = ['CyberDat C2 — итог дня %s:' % s['day'],
             'взято %d, принято %d, отклонено %d' % (s['claimed'], o.get('accepted', 0), o.get('refused', 0))]
    other = ['%s %d' % (OUTCOME_RU[k], n) for k, n in sorted(o.items()) if k not in ('accepted', 'refused')]
    if other:
        lines.append(', '.join(other))
    if s.get('auto'):
        lines.append('авто-оценка (auto-assessed): %d из %d' % (s['auto'], s['claimed']))
    codes = {}
    for r in s['refusals']:
        codes[r['code'] or '?'] = codes.get(r['code'] or '?', 0) + 1
    if codes:
        lines.append('коды отказов: ' + ', '.join('%s×%d' % kv for kv in sorted(codes.items())))
    if s['scenario']:
        lines.append('сценарий: ' + ', '.join('%s %d' % kv for kv in sorted(s['scenario'].items())))
    if s['generation_ms']:
        lines.append('генерация: ' + _stats_line(s['generation_ms'], _mmss))
    lines.append('резервная модель: %d' % len(s['backup']))
    if s.get('sleep_cancelled'):
        lines.append(_sleep_line(s))
    return '\n'.join(lines)
