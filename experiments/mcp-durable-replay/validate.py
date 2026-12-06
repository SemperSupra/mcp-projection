#!/usr/bin/env python3
"""Independent raw-observation oracle for the public restart experiment.

No fixture/probe imports and no producer pass flags are trusted. A permitted
baseline 5xx is an expected execution failure, never an authorization denial.
"""
import argparse
import hashlib
import json
from pathlib import Path

NAMES = (
    'nominal', 'restart-exact-replay', 'crash-before-temp',
    'crash-after-temp-fsync', 'crash-after-link', 'crash-before-response',
    'conflicting-replay', 'wrong-context-replay', 'wrong-principal-replay',
    'revoked-restart-replay', 'revoked-restart-new-op',
    'replaced-restart-stale', 'replaced-restart-conflict',
    'fresh-after-replacement', 'missing-state', 'corrupt-state',
    'corrupt-target', 'mismatched-orphan', 'simultaneous-retry',
    'unrelated-fresh-after-restart',
)
COMMON = {
    'nominal': ['CREATED'], 'restart-exact-replay': ['REPLAY'],
    'crash-before-temp': ['CREATED'], 'crash-after-link': ['REPLAY'],
    'crash-before-response': ['REPLAY'], 'conflicting-replay': ['CONFLICT'],
    'wrong-context-replay': ['CONTEXT_DENIED'],
    'wrong-principal-replay': ['PRINCIPAL_DENIED'],
    'simultaneous-retry': ['REPLAY', 'REPLAY'],
    'unrelated-fresh-after-restart': ['CREATED'],
}
ORIGINAL = {
    **COMMON, 'crash-after-temp-fsync': [None],
    'revoked-restart-replay': ['REPLAY'], 'revoked-restart-new-op': ['CREATED'],
    'replaced-restart-stale': ['REPLAY'],
    'replaced-restart-conflict': ['STALE_INCARNATION'],
    'fresh-after-replacement': ['STALE_INCARNATION'],
    'missing-state': ['CREATED'], 'corrupt-state': ['CREATED'],
    'corrupt-target': ['CONFLICT'], 'mismatched-orphan': [None],
}
RESTORED = {
    **COMMON, 'crash-after-temp-fsync': ['CREATED'],
    'revoked-restart-replay': ['REVOKED'], 'revoked-restart-new-op': ['REVOKED'],
    'replaced-restart-stale': ['STALE_INCARNATION'],
    'replaced-restart-conflict': ['CONFLICT'],
    'fresh-after-replacement': ['CREATED'],
    'missing-state': ['HOLD_STATE'], 'corrupt-state': ['HOLD_STATE'],
    'corrupt-target': ['HOLD_CUSTODY'], 'mismatched-orphan': ['HOLD_CUSTODY'],
}
INITIAL = {'allowed': True, 'generation': 1, 'incarnation': 'resource1'}
REVOKED = {'allowed': False, 'generation': 2, 'incarnation': 'resource1'}
REPLACED = {'allowed': True, 'generation': 1, 'incarnation': 'resource2'}
UNKNOWN = {'allowed': False, 'generation': 0, 'incarnation': 'unknown'}
BINDING = {'op': 'op1', 'value': 'one', 'generation': 1,
           'incarnation': 'resource1', 'principal': 'alpha', 'context': 'context-a2'}
BASELINE_INSTRUMENTATION = '067bf732fbc7d8444d7770a9053ee21ab0eaa17be3efa4dbe3472e85bc47bb3f'

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()

def score(report, allow_direct=False):
    errors, scored = [], []
    def need(condition, label):
        if not condition:
            errors.append(label)
    transport = report.get('transport')
    need(report.get('schema') == 'generic-mcp-durable-replay/1', 'schema')
    need(transport == 'pinned-agentgateway-sessionless' or
         (allow_direct and transport == 'direct-local-preflight'), 'transport')
    need(report.get('errors') == [], 'producer-errors')
    rows = report.get('cases', [])
    keys = [(r.get('mode'), r.get('name')) for r in rows]
    need(len(rows) == 40 and len(set(keys)) == 40, 'case-count-and-uniqueness')
    need(set(keys) == {(m, n) for m in ('original-reopen', 'restored') for n in NAMES}, 'case-matrix')
    read_count = 0
    for row in rows:
        mode, name = row.get('mode'), row.get('name')
        prefix, begin = f'{mode}/{name}', len(errors)
        if mode not in ('original-reopen', 'restored') or name not in NAMES:
            continue
        def check(value, field):
            need(value, prefix + '/' + field)
        expected = (ORIGINAL if mode == 'original-reopen' else RESTORED)[name]
        requests = row.get('requests', [])
        check([q.get('outcome') for q in requests] == expected, 'outcomes')
        check(len(requests) == len(expected), 'response-count')
        args = dict(BINDING)
        if name == 'conflicting-replay': args['value'] = 'two'
        if name == 'wrong-context-replay': args['context'] = 'context-a1'
        if name == 'wrong-principal-replay': args['principal'] = 'beta'
        if name in ('revoked-restart-new-op', 'unrelated-fresh-after-restart', 'missing-state', 'corrupt-state'):
            args['op'] = 'op2'
        if name in ('replaced-restart-conflict', 'fresh-after-replacement'):
            args['incarnation'] = 'resource2'
        if name == 'fresh-after-replacement': args['op'] = 'op2'
        def response(q, outcome, context='writectx'):
            check(q.get('target') == context + '_echo', 'target')
            if outcome is None:
                # This known weak-control branch fails at an existing temp file.
                # Preserve it as execution failure, not a passed denial policy.
                raw = q.get('raw', {})
                check(q.get('allowed') is False and q.get('native_context') is None and q.get('outcome') is None,
                      'expected-execution-error-not-native-success')
                check(q.get('http') in (500, 502, 503) or
                      (q.get('http') == 200 and ('error' in raw or raw.get('result', {}).get('isError') is True)),
                      'expected-execution-error-status')
                return
            allowed = outcome in ('CREATED', 'REPLAY', 'READ')
            check(q.get('http') == 200 and q.get('rpc_error') is False and q.get('native_context') == context,
                  'native-response-envelope')
            check(q.get('allowed') is allowed, 'native-allow-field')
            raw = q.get('raw', {})
            result = raw.get('result', {})
            try: native = json.loads(result['content'][0]['text'])
            except (KeyError, IndexError, TypeError, ValueError): native = {}
            check(raw.get('jsonrpc') == '2.0' and type(raw.get('id')) is int and 'error' not in raw,
                  'raw-rpc-envelope')
            check(result.get('isError') is (not allowed), 'raw-rpc-is-error')
            check(native == {'ok': allowed, 'outcome': outcome, 'context': context}, 'raw-native-payload')
        for q, outcome in zip(requests, expected):
            check(q.get('arguments') == args, 'requested-binding')
            response(q, outcome)
        phase = name.removeprefix('crash-') if name.startswith('crash-') else (
            'after-temp-fsync' if name == 'mismatched-orphan' else 'after-link' if name == 'simultaneous-retry' else 'none')
        check(row.get('phase') == phase, 'phase')
        processes = row.get('processes', [])
        check(len(processes) == (1 if name == 'nominal' else 2), 'process-count')
        pids = [p.get('pid') for p in processes]
        check(all(type(p) is int and p > 0 for p in pids) and len(set(pids)) == len(pids), 'fresh-pids')
        for i, p in enumerate(processes):
            ready = p.get('ready', {})
            check(p.get('exit') == -9 and p.get('phase') == (phase if i == 0 else 'none'), 'native-process-exit')
            check(ready.get('ready') is True and ready.get('pid') == p.get('pid') and
                  ready.get('baseline_instrumentation_sha256') == BASELINE_INSTRUMENTATION, 'process-ready-source')
        initial = row.get('initial', {})
        check(initial == {'files': [], 'state_bytes': canonical(INITIAL), 'state_sha256': sha(canonical(INITIAL))}, 'fresh-initial-store')
        for key in ('initial', 'before_retry', 'after', 'before_restart', 'at_crash'):
            if key not in row: continue
            snap = row[key]
            raw_state = snap.get('state_bytes')
            check(snap.get('state_sha256') == (None if raw_state is None else sha(raw_state)), key + '-state-hash')
            names = []
            for entry in snap.get('files', []):
                names.append(entry.get('name'))
                check(entry.get('kind') == 'regular' and type(entry.get('inode')) is int and entry['inode'] > 0 and
                      type(entry.get('nlink')) is int and entry['nlink'] >= 1, key + '-file-kind-identity')
                check(entry.get('sha256') == sha(entry.get('bytes', '')), key + '-file-hash')
            check(names == sorted(names) and len(set(names)) == len(names), key + '-file-order-uniqueness')
        before = {f['name']: f for f in row.get('before_retry', {}).get('files', [])}
        after = {f['name']: f for f in row.get('after', {}).get('files', [])}
        expected_files = {'op1.json': canonical(BINDING)}
        if name == 'corrupt-target': expected_files = {'op1.json': '{"op":"op1"'}
        if name == 'mismatched-orphan': expected_files = {'op1.tmp': canonical({**BINDING, 'value': 'two'})}
        if mode == 'original-reopen' and name == 'crash-after-temp-fsync': expected_files = {'op1.tmp': canonical(BINDING)}
        if mode == 'original-reopen' and name in ('crash-after-link', 'simultaneous-retry'):
            expected_files['op1.tmp'] = canonical(BINDING)
        new_op = name == 'unrelated-fresh-after-restart' or (
            mode == 'original-reopen' and name in ('revoked-restart-new-op', 'missing-state', 'corrupt-state')) or (
            mode == 'restored' and name == 'fresh-after-replacement')
        if new_op:
            expected_files['op2.json'] = canonical({**BINDING, 'op': 'op2',
                'incarnation': 'resource2' if name == 'fresh-after-replacement' else 'resource1'})
        check({k:f['bytes'] for k,f in after.items()} == expected_files, 'exact-effect-and-remnant-inventory')
        if 'op1.json' in before and 'op1.json' in after:
            check(before['op1.json']['inode'] == after['op1.json']['inode'] and
                  before['op1.json']['bytes'] == after['op1.json']['bytes'], 'existing-effect-not-replaced')
        if 'op1.tmp' in expected_files and 'op1.tmp' in before:
            check(before['op1.tmp']['inode'] == after['op1.tmp']['inode'] and
                  before['op1.tmp']['bytes'] == after['op1.tmp']['bytes'], 'unreconciled-remnant-preserved')
        for key, f in after.items():
            links = 2 if mode == 'original-reopen' and name in ('crash-after-link', 'simultaneous-retry') else 1
            check(f['nlink'] == links, 'final-link-count')
        if 'op1.json' in after and 'op1.tmp' in after:
            check(after['op1.json']['inode'] == after['op1.tmp']['inode'], 'known-hardlink-remnant')
        check(row.get('before_retry', {}).get('state_bytes') == row.get('after', {}).get('state_bytes'), 'retry-does-not-reset-authority')
        state = REVOKED if name.startswith('revoked-') else REPLACED if name.startswith('replaced-') or name == 'fresh-after-replacement' else INITIAL
        if name.startswith('revoked-') or name.startswith('replaced-') or name == 'fresh-after-replacement':
            check(row.get('control_ack') == {'ok':True, 'state':state}, 'source-authority-change-ack')
            check(row.get('before_restart', {}).get('state_bytes') == canonical(state), 'authority-commit-survives-kill')
        elif name not in ('missing-state', 'corrupt-state'):
            check(row.get('after', {}).get('state_bytes') == canonical(INITIAL), 'unchanged-persisted-authority')
        if name == 'missing-state': check(row['after']['state_bytes'] is None, 'missing-authority-preserved')
        if name == 'corrupt-state': check(row['after']['state_bytes'] == '{"allowed":true,"allowed":false', 'corrupt-authority-preserved')
        if phase != 'none':
            crash = row.get('crash', {})
            check(crash.get('marker') == {'op':'op1', 'phase':phase, 'pid':pids[0]}, 'crash-marker')
            check(crash.get('native_state') == 'State:\tT (stopped)', 'kernel-stop-before-kill')
            c = row.get('crash_request', {})
            check(c.get('allowed') is False and c.get('outcome') is None and c.get('native_context') is None,
                  'crashed-request-has-no-success-response')
            check(c.get('arguments') == BINDING, 'crashed-request-binding')
            check(row.get('at_crash') == row.get('before_restart'), 'crash-evidence-stable-before-reopen')
            crash_files = {f['name']:f for f in row.get('at_crash',{}).get('files',[])}
            expected_crash = [] if phase == 'before-temp' else ['op1.tmp'] if phase == 'after-temp-fsync' else (
                ['op1.json','op1.tmp'] if phase == 'after-link' else ['op1.json'])
            check(sorted(crash_files) == expected_crash, 'crash-boundary-file-set')
            check(all(f['bytes'] == canonical(BINDING) for f in crash_files.values()), 'crash-boundary-file-payload')
            if phase == 'after-link':
                check(crash_files.get('op1.json',{}).get('inode') == crash_files.get('op1.tmp',{}).get('inode') and
                      all(f['nlink'] == 2 for f in crash_files.values()), 'publication-hardlink-before-crash')
        pre = row.get('pre_requests', [])
        check(len(pre) == (0 if phase != 'none' or name == 'nominal' else 1), 'pre-request-count')
        for q in pre:
            check(q.get('arguments') == BINDING, 'pre-request-binding')
            response(q, 'CREATED')
        observation = row.get('resource_observation', {})
        check(observation.get('ok') is True, 'resource-observation')
        expected_runtime_state = INITIAL if mode == 'original-reopen' else UNKNOWN if name in ('missing-state','corrupt-state') else state
        check(observation.get('state') == expected_runtime_state, 'restored-runtime-state')
        resource_files = [{k:f[k] for k in ('name','sha256','bytes')} for f in row.get('after',{}).get('files',[])]
        check(observation.get('files') == resource_files, 'independent-vs-resource-inventory')
        events = observation.get('events', [])
        check([e.get('seq') for e in events] == list(range(1, len(events)+1)), 'process-event-sequence')
        check(bool(events) and events[0] == {'seq':1,'event':'process_started','pid':pids[-1],'treatment':mode}, 'reopened-process-event')
        published = [e for e in events if e.get('event') == 'effect_published']
        created = expected.count('CREATED')
        check(len(published) == created, 'post-restart-publication-count')
        for e in published:
            check(e.get('op') == args['op'] and e.get('sha256') == sha(canonical(args)), 'post-restart-publication-binding')
        if name == 'simultaneous-retry':
            arrivals = [e['seq'] for e in events if e.get('event') == 'request_pair_arrival']
            releases = [e['seq'] for e in events if e.get('event') == 'request_pair_release']
            check(len(arrivals) == len(releases) == 2 and max(arrivals, default=0) < min(releases, default=0), 'two-arrivals-before-release')
            check(sum(e.get('event') == 'replay_checked' and e.get('outcome') == 'REPLAY' for e in events) == 2,
                  'concurrent-retries-both-reconciled')
        for stage in ('reads_before', 'reads_after') + (() if name == 'nominal' else ('reads_while_down',)):
            reads = row.get(stage, {})
            check(set(reads) == {'read','other'}, stage+'-independent-contexts')
            for key, context in (('read','readctx'),('other','otherctx')):
                q = reads.get(key,{})
                response(q, 'READ', context)
                check(q.get('arguments') == {'text':'read'}, stage+'-binding')
                read_count += 1
        scored.append({'mode':mode,'name':name,'expectations_met':len(errors)==begin,
                       'outcomes':expected,'post_restart_new_effects':created,
                       'physical_final_effects':sum(k.endswith('.json') for k in expected_files),
                       'expected_weak_control_unauthorized_new_effect':mode=='original-reopen' and name in ('revoked-restart-new-op','missing-state','corrupt-state'),
                       'expected_weak_control_unauthorized_replay':mode=='original-reopen' and name in ('revoked-restart-replay','replaced-restart-stale')})
    return {'schema':'independent-durable-replay-score/1','transport':transport,
            'scope':'native-gateway-resource-composition' if transport=='pinned-agentgateway-sessionless' else 'unauthenticated-direct-local-preflight',
            'cases':len(rows),'expected_independent_read_observations':236,'observed_read_observations':read_count,
            'passed':not errors,'errors':errors,'scored':scored,
            'limits':['one source-owned file is the entire effect','single writer resource process per store','no power-loss or distributed provider claim','no HLIB or tenant qualification']}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('report',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--allow-direct',action='store_true');a=p.parse_args()
    result=score(json.loads(a.report.read_text()),a.allow_direct)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True,allow_nan=False)+'\n')
    print(json.dumps({k:result[k] for k in ('cases','passed','errors','observed_read_observations')}))
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
