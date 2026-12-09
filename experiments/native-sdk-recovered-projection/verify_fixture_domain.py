"""R48 narrow fixture evidence-domain regression, not a general MCP or authority verifier."""
import copy
import json
import sys
import verify as donor


def exact_keys(obj, keys):
    donor.require(type(obj) is dict and set(obj) == set(keys.split()), 'fixture object shape')


def strict_int(obj, *keys):
    for key in keys:
        donor.require(type(obj[key]) is int, 'fixture integer type')


def exact_fixture(report):
    donor.verify(report)
    for row in report['rows']:
        exact_keys(row, 'case scans sessions closes decision projection calls')
        strict_int(row, 'sessions', 'closes', 'calls')
        for scan in row['scans']:
            exact_keys(scan, 'start end ack pages status')
            strict_int(scan, 'start', 'end')
            for page in scan['pages']:
                exact_keys(page, 'tools more list_count')
                strict_int(page, 'list_count')
                for t in page['tools']:
                    typ = 'integer' if t['name'] == donor.TARGET and t['description'].startswith('r2:') else 'string'
                    schema = {'additionalProperties': False, 'properties': {'query': {'type': typ}}, 'required': ['query'], 'type': 'object'}
                    expected = {'description': t['description'], 'name': t['name'], 'inputSchema': schema}
                    donor.require(json.dumps(t, sort_keys=True) == json.dumps(expected, sort_keys=True), 'exact pinned synthetic tool definition')
        p = row['projection']
        if p is not None:
            exact_keys(p, 'presented full_bytes compact_bytes query_type response is_error')
            strict_int(p, 'full_bytes', 'compact_bytes')
            exact_keys(p['presented'], 'index selected')
            observed = row['scans'][-1]['pages'][-1]['tools'][-1]
            donor.require(json.dumps(p['presented']['selected'], sort_keys=True) == json.dumps(observed, sort_keys=True), 'exact selected definition encoding')
    return True


def sync_projection(r):
    row = r['rows'][2]
    tools = [t for p in row['scans'][-1]['pages'] for t in p['tools']]
    p = row['projection']
    p['presented']['selected'] = copy.deepcopy(tools[-1])
    p['full_bytes'] = donor.compact_size({'tools': tools})
    p['compact_bytes'] = donor.compact_size(p['presented'])


def selected(r):
    return r['rows'][2]['scans'][1]['pages'][2]['tools'][19]


def cases(original):
    for name, fn in [
        ('required_removed', lambda t: t['inputSchema'].pop('required')),
        ('required_empty', lambda t: t['inputSchema'].__setitem__('required', [])),
        ('extra_properties_allowed', lambda t: t['inputSchema'].__setitem__('additionalProperties', True)),
        ('root_type_changed', lambda t: t['inputSchema'].__setitem__('type', 'array')),
        ('query_enum_excludes_witness', lambda t: t['inputSchema']['properties']['query'].__setitem__('enum', [99])),
        ('destructive_annotation_added', lambda t: t.__setitem__('annotations', {'destructiveHint': True})),
    ]:
        r = copy.deepcopy(original)
        fn(selected(r))
        sync_projection(r)
        yield name, r
    for name, fn in [
        ('other_tool_required_removed', lambda r: r['rows'][1]['scans'][0]['pages'][0]['tools'][0]['inputSchema'].pop('required')),
        ('extra_row_field', lambda r: r['rows'][2].__setitem__('unexpected', 'fixture-control')),
        ('bool_call_count', lambda r: r['rows'][0].__setitem__('calls', True)),
        ('bool_epoch', lambda r: r['rows'][0]['scans'][0].__setitem__('start', False)),
        ('float_list_count', lambda r: r['rows'][0]['scans'][0]['pages'][0].__setitem__('list_count', 1.0)),
        ('float_byte_count', lambda r: r['rows'][2]['projection'].__setitem__('full_bytes', float(r['rows'][2]['projection']['full_bytes']))),
        ('bool_selected_additional_properties', lambda r: r['rows'][2]['projection']['presented']['selected']['inputSchema'].__setitem__('additionalProperties', 0)),
        ('wrong_target_name_control', lambda r: r['rows'][2]['projection']['presented']['selected'].__setitem__('name', 'wrong')),
    ]:
        r = copy.deepcopy(original)
        fn(r)
        if name == 'bool_selected_additional_properties':
            p = r['rows'][2]['projection']
            p['compact_bytes'] = donor.compact_size(p['presented'])
        yield name, r


def verdict(fn, r):
    try:
        fn(r)
        return 'ACCEPT'
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return 'REJECT'


def main():
    with open(sys.argv[1], encoding='utf-8') as f:
        report = json.load(f)
    donor.require(donor.verify(report) and exact_fixture(report), 'original fixture')
    results = [{'case': name, 'historical': verdict(donor.verify, m), 'candidate': verdict(exact_fixture, m)}
               for name, m in cases(report)]
    old = sum(x['historical'] == 'ACCEPT' for x in results)
    new = sum(x['candidate'] == 'ACCEPT' for x in results)
    donor.require(len(results) == 14 and old == 13 and new == 0, 'paired historical regression')
    print(json.dumps({'scope': 'pinned R46 fixture domain only', 'original_rows': len(report['rows']),
                      'historical_false_accepts': old, 'candidate_false_accepts': new, 'results': results},
                     indent=2))


if __name__ == '__main__':
    main()
