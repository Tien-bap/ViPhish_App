"""URLScan progress accepts the collection-only checkpoint shape."""
from io import StringIO
import unittest

from backend.modules.collection.urlscan.progress import CollectionProgress


class CollectionProgressTests(unittest.TestCase):
    def test_sync_uses_request_and_scan_counts_without_model_counters(self):
        output = StringIO()
        progress = CollectionProgress(stream=output, heartbeat_seconds=60)
        try:
            progress.sync({'requests_used': 1, 'max_requests': 3, 'scans_added': 4})
            self.assertEqual(progress.counters['requests'], 1)
            self.assertEqual(progress.counters['scans'], 4)
            self.assertNotIn('scored', progress.counters)
            progress.phase('PROCESSING', 'normalize')
            self.assertNotIn('scored=', output.getvalue())
        finally:
            progress.close()


if __name__ == '__main__':
    unittest.main()
