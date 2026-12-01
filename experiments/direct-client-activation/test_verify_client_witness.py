"""Independent synthetic receipt tests, no hosted connection or credential."""
import copy
import hashlib
import json
import unittest
import verify_client_witness as v

INSTANCE = 'ab' * 16
OLD = 'oldnonce0123456789'
NEW = 'newnonce0123456789'


def fixture(nonce, full=True):
    # Reconstruct the native fixture's documented receipt shape independently.
    payload = b'toolbelt-direct-synthetic-fixture\n' * 4096
    digest = hashlib.sha256(payload).hexdigest()
    terminal = hashlib.sha256(nonce.encode()).hexdigest()
    data = [('storage', 'status', {'read_only': True, 'sha256': digest}),
            ('shell', 'status', {'read_only': True, 'identity': 'fixture-only'}),
            ('storage', 'copy_fixture', {'replay': False, 'sha256': digest, 'bytes': len(payload)}),
            ('shell', 'pty_fixture', {'replay': False, 'sha256': terminal, 'pty_native_witness': True}),
            ('storage', 'copy_fixture', {'replay': True, 'sha256': digest, 'bytes': len(payload)}),
            ('shell', 'pty_fixture', {'replay': True, 'sha256': terminal})]
    return [dict(instance=INSTANCE, nonce=nonce, role=role, operation=op, ok=True, **extra)
            for role, op, extra in (data if full else data[:2])]


def encode(items):
    return b''.join(json.dumps(row, sort_keys=True).encode() + b'\n' for row in items)


class Verify(unittest.TestCase):
    def setUp(self):
        self.activation = dict(mode='activate-live', hosted_runtime_ready=True,
                               tunnel_process_stopped=True, fixture_cleanup_verified=True,
                               checks=[dict(name=n, **{'pass': True}) for n in ('fixture_started',
                                   'native_gateway_preflight', 'official_doctor',
                                   'native_runtime_ready_and_poll_observed')])
        self.baseline = encode(fixture(OLD))
        self.client = fixture(NEW)
        self.delta = copy.deepcopy(self.client)

    def call(self, mode='full', nonce=NEW):
        return v.correlate(self.activation, self.baseline, self.baseline + encode(self.delta),
                           self.client, nonce, mode)

    def reject(self, reason, **kw):
        with self.assertRaisesRegex(v.InvalidEvidence, '^' + reason + '$'):
            self.call(**kw)

    def test_full(self):
        r = self.call()
        self.assertEqual((r['status'], r['calls']), ('CORRELATED', 6))
        self.assertFalse(r['client_identity_attested'])
        self.assertFalse(r['hosted_service_independently_attested'])
        self.assertNotIn(NEW, json.dumps(r))

    def test_read_only(self):
        self.delta = self.delta[:2]
        self.client = self.client[:2]
        self.assertEqual(self.call('read-only')['calls'], 2)

    def test_local_mode_rejected(self):
        self.activation['mode'] = 'qualify-local'
        self.reject('LIVE_RECEIPT_REQUIRED')

    def test_live_not_ready(self):
        self.activation['hosted_runtime_ready'] = False
        self.reject('LIVE_RECEIPT_REQUIRED')

    def test_cleanup_required(self):
        self.activation['fixture_cleanup_verified'] = False
        self.reject('LIVE_RECEIPT_REQUIRED')

    def test_missing_doctor(self):
        self.activation['checks'].pop(2)
        self.reject('ACTIVATION_CHECK_MISSING')

    def test_failed_check(self):
        self.activation['checks'][0]['pass'] = False
        self.reject('ACTIVATION_CHECK_FAILED')

    def test_reused_local_nonce(self):
        self.reject('FRESH_NONCE_REQUIRED', nonce=OLD)

    def test_malformed_nonce(self):
        self.reject('NONCE_FORMAT', nonce='bad;command')

    def test_missing_native(self):
        self.delta.pop()
        self.reject('WITNESS_COUNT')

    def test_duplicate_native(self):
        self.delta.append(self.delta[-1])
        self.reject('WITNESS_COUNT')

    def test_client_missing(self):
        self.client.pop()
        self.reject('WITNESS_COUNT')

    def test_wrong_instance(self):
        self.delta[0]['instance'] = 'cd' * 16
        self.reject('ROW_MISMATCH')

    def test_wrong_digest(self):
        self.delta[2]['sha256'] = '0' * 64
        self.reject('ROW_MISMATCH')

    def test_wrong_replay(self):
        self.delta[4]['replay'] = False
        self.reject('ROW_MISMATCH')

    def test_wrong_pty(self):
        self.delta[3].pop('pty_native_witness')
        self.reject('ROW_MISMATCH')

    def test_wrong_client(self):
        self.client[0]['ok'] = False
        self.reject('ROW_MISMATCH')

    def test_wrong_type(self):
        self.delta[0]['ok'] = 1
        self.reject('ROW_MISMATCH')

    def test_unrelated_operation(self):
        self.delta[0]['nonce'] = 'othernonce01234567'
        self.reject('ROW_MISMATCH')

    def test_unexpected_mutation_read_only(self):
        self.reject('WITNESS_COUNT', mode='read-only')

    def test_unexpected_field(self):
        self.delta[0]['raw'] = 'synthetic-only'
        self.reject('ROW_MISMATCH')

    def test_truncated_baseline(self):
        with self.assertRaisesRegex(v.InvalidEvidence, 'BASELINE_PREFIX'):
            v.correlate(self.activation, self.baseline, self.baseline[1:] + encode(self.delta),
                        self.client, NEW, 'full')

    def test_bad_baseline(self):
        base = fixture(OLD)
        base[2]['bytes'] += 1
        self.baseline = encode(base)
        self.reject('ROW_MISMATCH')

    def test_duplicate_json_field(self):
        with self.assertRaisesRegex(v.InvalidEvidence, 'DUPLICATE_JSON_FIELD'):
            v.parse(b'{"ok":true,"ok":false}')

    def test_nonfinite_json(self):
        with self.assertRaisesRegex(v.InvalidEvidence, 'NONFINITE_JSON'):
            v.parse(b'{"x":NaN}')


if __name__ == '__main__':
    unittest.main(verbosity=2)
