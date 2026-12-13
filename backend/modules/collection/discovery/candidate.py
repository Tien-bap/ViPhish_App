"""Provider-neutral representation of one discovered URL occurrence."""
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Candidate:
    original_url: str | None
    provider: str
    provider_record_id: str | None = None
    provider_detected_at: str | None = None
    provider_verified_at: str | None = None
    provider_status: str | None = None
    feed_checked_at: str | None = None
    snapshot_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self):
        return asdict(self)
