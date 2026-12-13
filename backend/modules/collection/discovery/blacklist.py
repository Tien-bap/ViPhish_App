"""Provider registry and shared capabilities for Blacklist Collection."""
from dataclasses import dataclass, field


PROVIDER_NAMES = ('openphish', 'phishunt', 'tweetfeed')
MAX_BLACKLIST_PROCESSING_URLS = 100_000
MAX_PENDING_PROVIDER_PAGE_BYTES = 16 * 1024 * 1024
MAX_PENDING_PROVIDER_PAGE_CANDIDATES = 50_000
FULL_OF_DAY_BATCH_SIZE = 64
PROVIDER_LABELS = {
    'openphish': 'OpenPhish',
    'phishunt': 'Phishunt',
    'tweetfeed': 'TweetFeed',
}
PROVIDER_MODES = {
    'openphish': frozenset(('full', 'incremental', 'full_of_day')),
    'phishunt': frozenset(('full', 'incremental', 'recent', 'full_of_day')),
    'tweetfeed': frozenset(('full', 'incremental', 'recent', 'full_of_day')),
}


def supports_mode(providers, mode):
    return (isinstance(mode,str) and bool(providers)
            and all(isinstance(provider,str) and mode in PROVIDER_MODES.get(provider, ())
                    for provider in providers))


def supported_modes(providers):
    if not providers:
        return frozenset()
    modes = set(PROVIDER_MODES.get(providers[0], ()))
    for provider in providers[1:]:
        modes.intersection_update(PROVIDER_MODES.get(provider, ()))
    return frozenset(modes)


def collection_run_source(providers):
    if providers == ['openphish']:
        return 'blacklist.openphish'
    if len(providers) == 1:
        return 'blacklist.' + providers[0]
    return 'blacklist.multi'


def provider_collection_source(provider):
    """Stable child source name; old OpenPhish runs keep their original name."""
    return 'blacklist.' + provider


@dataclass(frozen=True)
class ProviderBatch:
    provider: str
    candidates: list[dict] = field(default_factory=list)
    requests: int = 0
    pages: int = 0
    complete: bool = True
    warning: str | None = None
    not_modified: bool = False
    metadata: dict = field(default_factory=dict)


class BlacklistProviderManager:
    """Resolve the selected public feed adapter without coupling the engine to APIs."""
    def __init__(self, *, adapters=None, openphish_factory=None,
                 phishunt_factory=None, tweetfeed_factory=None):
        self.adapters = dict(adapters or {})
        self.openphish_factory = openphish_factory
        self.phishunt_factory = phishunt_factory
        self.tweetfeed_factory = tweetfeed_factory

    def adapter(self, provider):
        if provider in self.adapters:
            return self.adapters[provider]
        if provider == 'openphish':
            from .openphish import OpenPhishProvider
            factory = self.openphish_factory or OpenPhishProvider
            return factory()
        if provider == 'phishunt':
            from .phishunt import PhishuntProvider
            factory = self.phishunt_factory or PhishuntProvider
            return factory()
        if provider == 'tweetfeed':
            from .tweetfeed import TweetFeedProvider
            factory = self.tweetfeed_factory or TweetFeedProvider
            return factory()
        raise ValueError('Blacklist provider is unavailable')
