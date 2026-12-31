"""The talk with the server about AI News: claim, complete and fail with the protocol ai-1, over the connection of the worker (its
keys, its limit of requests, its retries). A server without this protocol answers 426: then there is no AI News yet, and nothing else."""
import copy
import uuid

from ..jsonutil import JSONRejected, dumps_wire, loads_strict
from ..transport import MAX_BODY, MAX_RESPONSE, ApiError, Transport, TransportError

PROTOCOL = 'ai-1'


class _Wire(Transport):
    """The connection of the worker under another protocol. Made by copying it: counters and lock stay the same objects."""

    def _error(self, status, headers, data):
        code, retry, diag = super()._error(status, headers, data)
        if code.startswith('HTTP_') and len(data) <= MAX_RESPONSE:
            try:
                error = loads_strict(data)['error']
                if isinstance(error['code'], str) and error['code'].replace('_', '').isalnum():
                    return error['code'][:64], retry or error.get('retry_after_seconds'), {'field': error.get('field')}
            except (JSONRejected, KeyError, TypeError):
                pass
        return code, retry, diag


class Channel:
    protocol = PROTOCOL

    def __init__(self, transport, build):
        self.wire = copy.copy(transport)
        self.wire.__class__ = _Wire
        self.wire.protocol = self.protocol
        self.build = build

    def _call(self, action, **body):
        body = {'request_id': str(uuid.uuid4()), 'protocol': self.protocol, 'worker_version': str(self.build), **body}
        raw = dumps_wire(body)
        if len(raw) > MAX_BODY:
            raise ApiError(413, 'REQUEST_TOO_LARGE')

        def accept(headers, data):
            if len(data) > MAX_RESPONSE:
                raise TransportError('RESPONSE_TOO_LARGE')
            if headers.get('X-CyberDat-Protocol') != self.protocol:
                raise ApiError(426, 'UNSUPPORTED_PROTOCOL')
            try:
                value = loads_strict(data)
            except JSONRejected:
                raise TransportError('RESPONSE_JSON')
            if not isinstance(value, dict) or value.get('request_id') != body['request_id'] or value.get('protocol') != self.protocol:
                raise TransportError('RESPONSE_SCHEMA')
            return value
        return self.wire._send('POST', action, raw, 'application/json; charset=utf-8', {}, (200,), accept, 120, policy=self.wire.image_policy)

    def claim(self):
        """(task or None, reason)."""
        got = self._call('claim')
        task = got.get('task')
        if task is not None and not (isinstance(task, dict) and isinstance(task.get('id'), int) and isinstance(task.get('token'), str) and task.get('kind') in ('select', 'article') and isinstance(task.get('payload'), dict)):
            raise TransportError('RESPONSE_SCHEMA')
        return task, str(got.get('reason') or '')

    def complete(self, task, result):
        return self._call('complete', task_id=task['id'], token=task['token'], result=result)

    def fail(self, task, code):
        return self._call('fail', task_id=task['id'], token=task['token'], code=code)
