"""Local draft 2020-12 schema registry with asserted formats. No $ref is ever fetched from the network.

The schema files are read from the repository (schemas/content-agent-c2) and must be byte-identical (after CRLF->LF) to
the contract commit pinned in contract-pin.json; otherwise the worker refuses to start.
"""
import datetime
import hashlib
import json
import re
import uuid
from pathlib import Path

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

PIN = json.loads(Path(__file__).with_name('contract-pin.json').read_text(encoding='utf-8'))
BASE = 'https://cyberdat.eu/schemas/content-agent-c2/'


class ContractMismatch(Exception):
    pass


def default_schema_dir():
    return Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2'


def verify_pin(schema_dir):
    for name, digest in PIN['files'].items():
        data = Path(schema_dir, name).read_bytes().replace(b'\r\n', b'\n')
        if hashlib.sha256(data).hexdigest() != digest:
            raise ContractMismatch(name)


_FC = jsonschema.FormatChecker(formats=())


@_FC.checks('date-time', raises=ValueError)
def _date_time(value):
    if not isinstance(value, str):
        return True
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})', value)
    if not m:
        raise ValueError('date-time')
    datetime.date(int(m[1]), int(m[2]), int(m[3]))
    if int(m[4]) > 23 or int(m[5]) > 59 or int(m[6]) > 60:
        raise ValueError('time')
    return True


_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*(?:#(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*)?")


@_FC.checks('uri', raises=ValueError)
def _uri(value):
    if isinstance(value, str) and not _URI.fullmatch(value):
        raise ValueError('uri')
    return True


@_FC.checks('json-pointer', raises=ValueError)
def _json_pointer(value):
    if isinstance(value, str) and not re.fullmatch(r'(?:/(?:[^~/]|~[01])*)*', value):
        raise ValueError('json-pointer')
    return True


@_FC.checks('uuid', raises=ValueError)
def _uuid(value):
    if isinstance(value, str):
        uuid.UUID(value)
        if len(value) != 36:
            raise ValueError('uuid')
    return True


class Schemas:
    def __init__(self, schema_dir=None, check_pin=True):
        self.dir = Path(schema_dir or default_schema_dir())
        if check_pin:
            verify_pin(self.dir)
        self.docs = {}
        resources = []
        for p in sorted(self.dir.glob('*.schema.json')):
            doc = json.loads(p.read_text(encoding='utf-8'))
            self.docs[p.name] = doc
            resources.append((doc['$id'], Resource.from_contents(doc, default_specification=DRAFT202012)))
        self.registry = Registry().with_resources(resources).crawl()
        for doc in self.docs.values():
            jsonschema.Draft202012Validator.check_schema(doc)

    def validator(self, ref):
        """ref: 'job.schema.json' or 'claim.schema.json#/$defs/request'."""
        name, _, frag = ref.partition('#')
        schema = {'$ref': BASE + name + ('#' + frag if frag else '')}
        return jsonschema.Draft202012Validator(schema, registry=self.registry, format_checker=_FC)

    def is_valid(self, ref, instance):
        return self.validator(ref).is_valid(instance)

    def check(self, ref, instance):
        return not any(True for _ in self.validator(ref).iter_errors(instance))
