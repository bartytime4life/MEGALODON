#!/usr/bin/env python3
"""Offer MEGALODON's guardian calls to an AI agent as four MCP tools.

Run this beside the agent, never on the protected computer. It speaks the Model Context Protocol on standard input
and output, and passes each tool call to `megalodon guardian intake` through one command fixed when it starts,
normally ssh with a key that can run nothing else:

    guardian_mcp.py -- ssh -T -o BatchMode=yes megalodon-guardian@10.77.0.20

It holds no authority. The protected computer checks every call again, and the owner approves every request there.
Nothing the model writes becomes part of the command: it is sent as one JSON object on the command's standard input.
Standard library only, one file, so it can be copied and read.
"""
from __future__ import annotations

import json
import re
import selectors
import subprocess
import sys
import time

CALL_SCHEMA = 'megalodon-guardian-call-v1'
REPLY_SCHEMAS = ('megalodon-guardian-reply-v1', 'megalodon-guardian-case-v1')
REQUEST_SCHEMA = 'megalodon-guardian-request-v1'
VERSIONS = ('2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05')
MAX_LINE = 64 * 1024
MAX_REPLY = 256 * 1024
SECONDS = 30
ACTIONS = ['suspend_process', 'block_address', 'quarantine_file']
REASONS = ['ACTIVE_INTRUSION', 'MALWARE_SUSPECTED', 'RANSOMWARE_SUSPECTED', 'DATA_LEAVING', 'CREDENTIAL_THEFT',
           'OWNER_ASKED']


def _text(pattern, description):
    return dict(type='string', pattern=f'^{pattern}$', description=description)


def _tool(name, description, read_only=True, **properties):
    return dict(name=name, description=description,
                inputSchema=dict(type='object', properties=properties, required=list(properties),
                                 additionalProperties=False),
                annotations=dict(readOnlyHint=read_only, destructiveHint=False, openWorldHint=False))


TOOLS = [
    _tool('list_incidents', 'List open security incidents on the protected computer: rule names, severity, times '
                            'and counts.'),
    _tool('read_case', 'Open a case for one incident: its findings and numbered targets. A case expires after about '
                       '10 minutes.',
          incident=_text('[0-9a-f]{12}', 'An incident from list_incidents')),
    _tool('request_action', 'Ask the owner to approve one action on one numbered target of a case. This does not '
                            'carry it out. Ask once, then use read_outcome.', read_only=False,
          case=_text('case-[0-9a-f]{16}', 'The case from read_case'),
          action=dict(type='string', enum=ACTIONS, description='The action that read_case lists for the target'),
          target=_text('t[1-9][0-9]?', 'The target number, such as t1'),
          reason=dict(type='string', enum=REASONS, description='Why')),
    _tool('read_outcome', 'Read what became of a request: waiting, denied, expired, applied and so on.',
          request=_text('req-[0-9a-f]{16}', 'The request from request_action')),
]


def _call(name, arguments):
    """The one JSON object to send for a tool call, or None when it does not fit the tool's own schema."""
    tool = next((t for t in TOOLS if t['name'] == name), None)
    if tool is None or type(arguments) is not dict or set(arguments) != set(tool['inputSchema']['properties']):
        return None
    for key, rule in tool['inputSchema']['properties'].items():
        value = arguments[key]
        if type(value) is not str or ('enum' in rule and value not in rule['enum']) \
                or ('pattern' in rule and not re.fullmatch(rule['pattern'][1:-1], value)):
            return None
    if name == 'list_incidents':
        return dict(schema=CALL_SCHEMA, call='incidents')
    if name == 'read_case':
        return dict(schema=CALL_SCHEMA, call='case', incident=arguments['incident'])
    if name == 'read_outcome':
        return dict(schema=CALL_SCHEMA, call='outcome', request=arguments['request'])
    return dict(schema=CALL_SCHEMA, call='request', request=dict(arguments, schema=REQUEST_SCHEMA))


def _run(command, data, seconds):
    """What the command prints, or None once it passes MAX_REPLY or the time limit. It never outlives this call."""
    ends, output = time.monotonic() + seconds, b''
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          bufsize=0) as child, selectors.DefaultSelector() as ready:
        try:
            try:
                child.stdin.write(data)  # one short line, which fits in the pipe
            except BrokenPipeError:
                pass
            child.stdin.close()
            ready.register(child.stdout, selectors.EVENT_READ)
            while ready.select(max(0, ends - time.monotonic())):
                part = child.stdout.read(MAX_REPLY + 1 - len(output))
                if not part:
                    child.wait(max(0, ends - time.monotonic()))
                    return output
                output += part
                if len(output) > MAX_REPLY:
                    break
            return None
        finally:
            child.kill()


def forward(command, call, *, seconds=SECONDS):
    """Send one call and return the reply, or a fixed code. What the command prints as errors is not passed on."""
    try:
        output = _run(command, json.dumps(call).encode() + b'\n', seconds)
        reply = None if output is None else json.loads(output)
    except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError):
        reply = None
    if type(reply) is not dict or reply.get('schema') not in REPLY_SCHEMAS or type(reply.get('status')) is not str:
        return dict(status='refused', code='NOT_REACHED')
    return reply


def answer(message, command):
    """The JSON-RPC answer to one message, or None when it needs none."""
    if type(message) is not dict or message.get('jsonrpc') != '2.0' or type(message.get('method')) is not str:
        return dict(jsonrpc='2.0', id=None, error=dict(code=-32600, message='Invalid request'))
    if 'id' not in message:
        return None
    number, method, params = message['id'], message['method'], message.get('params', {})
    if type(number) not in (str, int):
        return dict(jsonrpc='2.0', id=None, error=dict(code=-32600, message='Invalid request'))

    def result(**value):
        return dict(jsonrpc='2.0', id=number, result=value)
    if type(params) is not dict:
        return dict(jsonrpc='2.0', id=number, error=dict(code=-32602, message='Invalid params'))
    if method == 'initialize':
        asked = params.get('protocolVersion')
        return result(protocolVersion=asked if asked in VERSIONS else VERSIONS[0], capabilities=dict(tools={}),
                      serverInfo=dict(name='megalodon-guardian', version='1'),
                      instructions='You may ask for a response. Only the owner can approve it. A refusal is final '
                                   'for that request: report it and do not look for another way.')
    if method == 'ping':
        return result()
    if method == 'tools/list':
        return result(tools=TOOLS)
    if method == 'tools/call':
        call = _call(params.get('name'), params.get('arguments', {}))
        reply = forward(command, call) if call else dict(status='refused', code='NOT_A_REQUEST')
        return result(content=[dict(type='text', text=json.dumps(reply, sort_keys=True))],
                      isError=reply['status'] == 'refused')
    return dict(jsonrpc='2.0', id=number, error=dict(code=-32601, message='Method not found'))


def serve(command, source, sink):
    while line := source.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            return 2                     # the rest of the line would be read as other messages
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            reply = dict(jsonrpc='2.0', id=None, error=dict(code=-32700, message='Parse error'))
        else:
            reply = answer(message, command)
        if reply is not None:
            sink.write(json.dumps(reply).encode() + b'\n')
            sink.flush()
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2 or argv[0] != '--':
        print('usage: guardian_mcp.py -- COMMAND [ARGUMENT ...]   (normally ssh; see docs/guardian-connection.md)',
              file=sys.stderr)
        return 2
    return serve(argv[1:], sys.stdin.buffer, sys.stdout.buffer)


if __name__ == '__main__':
    sys.exit(main())
