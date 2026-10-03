"""Controlled thread/network interleavings, real signatures; no live-stack claim."""
import io
import json
import threading
import time
import unittest
from unittest import mock
import test_verify_dpop as F

V = F.V

class RevocationRaceTest(unittest.TestCase):
    setUp = F.VerifierTest.setUp
    call = F.VerifierTest.call
    cache_on = F.VerifierTest.cache_on

    def info(self):
        return {'active': True, 'sub': 'subject-1', 'aud': F.STUB_AUDIENCE,
                'exp': int(time.time()) + 3600, 'cnf': {'jkt': self.key.jkt}}

    def feed(self, sequence=1, subject='subject-1'):
        return mock.patch.object(V.urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps({
            'events': [{'sequence_number': sequence, 'event_type': 'account_disabled', 'subject_id': subject}],
            'next_since': sequence, 'has_more': False, 'oldest_available': sequence,
            'newest_available': sequence}).encode()))

    def test_initial_seek_drops_entries_inserted_while_it_was_pending(self):
        self.cache_on()
        self.call()
        self.assertEqual(len(V._CACHE), 1)
        with self.feed(): V._poll_feed()
        self.assertEqual(len(V._CACHE), 0, 'head seek retained an entry whose revocation it skipped')

    def test_rollback_sequence_gap_advances_cursor_without_cache_flush(self):
        self.cache_on()
        V._FEED_STATE['seeked_to_head'] = True
        self.call()
        with self.feed(3, 'another-subject'): V._poll_feed()
        self.assertEqual(V._FEED_STATE['since'], 3)
        self.assertEqual(len(V._CACHE), 1)

    def interleaving(self, fail=False):
        self.cache_on()
        V._FEED_STATE['seeked_to_head'] = True
        if fail:
            self.call()
            V._FEED_STATE['last_good_at'] = time.time() - 100
        entered, release = threading.Event(), threading.Event()
        info, result = self.info(), {}
        def delayed(*args, **kwargs):
            entered.set()
            if not release.wait(5): raise RuntimeError('test failed to release introspection')
            if fail: raise V.DpopError('injected issuer outage', 503)
            return info
        def request():
            try: result['accepted'] = self.call()
            except BaseException as e: result['error'] = e
        with mock.patch.object(V, '_introspect', delayed):
            thread = threading.Thread(target=request)
            thread.start()
            try:
                self.assertTrue(entered.wait(5), 'introspection never started')
                with self.feed(): V._poll_feed()
            finally:
                release.set()
                thread.join(5)
                self.assertFalse(thread.is_alive())
        self.assertIsInstance(result.get('error'), V.DpopError, 'a revoked token was accepted after feed consumption')
        self.assertEqual(len(V._CACHE), 0)

    def test_feed_event_fences_late_active_introspection(self): self.interleaving()
    def test_feed_event_fences_captured_stale_fallback(self): self.interleaving(fail=True)

    def test_expired_active_introspection_is_refused(self):
        info = {**self.info(), 'exp': int(time.time()) - 1}
        with mock.patch.object(V, '_introspect', return_value=info):
            with self.assertRaisesRegex(V.DpopError, 'expir'): self.call()

    def test_expiry_is_checked_after_coalesced_wait(self):
        self.cache_on()
        outer = self
        class Waiter:
            def wait(self, timeout):
                # Models a delayed follower resuming after the token expired.
                V._CACHE[F.TOKEN] = {'sub':'subject-1','jkt':outer.key.jkt,'aud':F.STUB_AUDIENCE,
                    'exp':time.time()-1,'cached_at':time.time(),'verified_at':time.time()}
                return True
        V._INFLIGHT[F.TOKEN] = Waiter()
        with self.assertRaisesRegex(V.DpopError, 'expir'): self.call()

    def test_poll_cursor_updates_are_serialized(self):
        self.cache_on()
        V._FEED_STATE['seeked_to_head'] = True
        entered, release, attempted = threading.Event(), threading.Event(), threading.Event()
        calls = []
        def delayed(*args, **kwargs):
            calls.append(1)
            entered.set()
            if not release.wait(5): raise RuntimeError('test did not release feed response')
            return io.BytesIO(json.dumps({'events': [], 'next_since': 0, 'has_more': False}).encode())
        def second():
            attempted.set()
            V._poll_feed()
        with mock.patch.object(V.urllib.request, 'urlopen', side_effect=delayed):
            a = threading.Thread(target=V._poll_feed)
            b = threading.Thread(target=second)
            a.start()
            try:
                self.assertTrue(entered.wait(5))
                b.start()
                self.assertTrue(attempted.wait(5))
                time.sleep(0.06)
                self.assertEqual(len(calls), 1, 'feed requests overlapped before cursor commit')
            finally:
                release.set()
                a.join(5)
                if b.ident is not None: b.join(5)
                self.assertFalse(a.is_alive() or b.is_alive())

if __name__ == '__main__': unittest.main(verbosity=2)
