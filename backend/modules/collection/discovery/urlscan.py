"""Adapt existing URLScan scan records to the provider-neutral Candidate shape."""
from .candidate import Candidate


class URLScanAdapter:
    name = 'urlscan'

    @staticmethod
    def candidates(scans):
        result=[]
        for scan in scans:
            task=scan.get('task') if isinstance(scan.get('task'),dict) else {}
            record_id=scan.get('_id') or task.get('uuid')
            result.append(Candidate(
                original_url=task.get('url'),
                provider='urlscan',
                provider_record_id=record_id if isinstance(record_id,str) and record_id else None,
                provider_detected_at=None,
                provider_verified_at=None,
                provider_status=None,
                feed_checked_at=None,
                snapshot_id=None,
                metadata={'scan_time':task.get('time')},
            ))
        return result
