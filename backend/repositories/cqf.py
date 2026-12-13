"""Conservative, rules-only Content Quality Filter.

Rules and their frozen evaluation metadata are exposed to the app settings UI.
The small enabled-state file lives beside the CQF research artifacts; missing or
invalid configuration falls back to the reviewed per-rule defaults.
"""
import json
import hashlib
import os
from pathlib import Path
import tempfile
import threading

from backend.paths import DATA_ROOT


ENGINE_REVISION = 'cqf-diagnostic-explainable-v2'
STAGE = 'QUALITY'
LABELS = frozenset({'HAS_QUALITY', 'NO_QUALITY'})
DECISIONS = frozenset((*LABELS, 'UNKNOWN'))
SETTINGS_PATH = DATA_ROOT / 'experiments' / 'content_quality' / 'cqf_settings.json'

RULES = tuple(json.loads(Path(__file__).with_name('cqf_rules.json').read_text(encoding='utf-8')))
RULE_BY_ID = {rule['id']: rule for rule in RULES}
RULESET_FINGERPRINT = hashlib.sha256(json.dumps(RULES, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
_SETTINGS_LOCK = threading.Lock()


def _text(value):
    return ' '.join(value.split()).casefold() if isinstance(value, str) else ''


def _structure(dom):
    value = dom.get('structure')
    return [node for node in value if isinstance(node, dict)] if isinstance(value, list) else []


def _complete_evidence(dom, evidence):
    return (
        isinstance(dom, dict)
        and dom.get('truncated') is False
        and isinstance(dom.get('visible_text'), str)
        and isinstance(dom.get('structure'), list)
        and all(isinstance(node, dict) and isinstance(node.get('tag'), str) for node in dom['structure'])
        and all(isinstance(dom.get(key, []), list) for key in ('links', 'inputs', 'forms', 'buttons', 'meta'))
        and isinstance(evidence, dict)
        and evidence.get('html_available') is True
        and evidence.get('text_available') is True
        and evidence.get('text_matches_dom') is True
    )


def _validated_settings(path=SETTINGS_PATH):
    defaults = {rule['id']: rule.get('default_enabled', True) is True for rule in RULES}
    target = Path(path)
    if not target.exists():
        return defaults
    try:
        data = json.loads(target.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'CQF settings file is unreadable or invalid: {target}: {exc}') from exc
    if not isinstance(data, dict) or set(data)-{'version','enabled'}:
        raise ValueError(f'CQF settings file has an unsupported structure: {target}')
    if data.get('version',1)!=1 or not isinstance(data.get('enabled'),dict):
        raise ValueError(f'CQF settings file must contain version 1 and an enabled object: {target}')
    enabled=data['enabled']
    if any(type(value) is not bool for value in enabled.values()):
        raise ValueError(f'CQF settings file contains non-boolean rule values: {target}')
    return {rule_id: enabled.get(rule_id, default) for rule_id, default in defaults.items()}


def enabled_rule_ids(path=SETTINGS_PATH):
    return frozenset(rule_id for rule_id, active in _validated_settings(path).items() if active)


def set_rule_enabled(rule_id, enabled, path=SETTINGS_PATH):
    """Persist a rule toggle atomically, preserving other known rule states."""
    if rule_id not in RULE_BY_ID or not isinstance(enabled, bool):
        raise ValueError('Cấu hình rule CQF không hợp lệ')
    with _SETTINGS_LOCK:
        states = _validated_settings(path)
        states[rule_id] = enabled
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix='.cqf-settings-', suffix='.tmp', dir=target.parent)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump({'version': 1, 'enabled': states}, stream, ensure_ascii=False, indent=2)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except Exception:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
    return states


def rules_payload(path=SETTINGS_PATH):
    states = _validated_settings(path)
    output = []
    for rule in RULES:
        entry = {key: value for key, value in rule.items() if key not in {'reason'}}
        entry['enabled'] = states[rule['id']]
        output.append(entry)
    return output


def resolve_rule_votes(has_quality_rules=(), no_quality_rules=()):
    """Resolve rule votes without forcing a binary result."""
    has = tuple(sorted(set(has_quality_rules)))
    no = tuple(sorted(set(no_quality_rules)))
    if has and no:
        return {'label': 'UNKNOWN', 'reason': 'RULE_CONFLICT'}
    if has:
        return {'label': 'HAS_QUALITY', 'reason': '+'.join(has)}
    if no:
        return {'label': 'NO_QUALITY', 'reason': '+'.join(no)}
    return {'label': 'UNKNOWN', 'reason': 'NO_CONFIDENT_RULE'}


def classify_dom(dom, evidence=None, enabled_rules=None):
    """Classify a captured page; incomplete evidence and disabled rules abstain."""
    if not _complete_evidence(dom, evidence):
        return {'label': 'UNKNOWN', 'reason': 'EVIDENCE_INCOMPLETE'}

    active = set(enabled_rule_ids() if enabled_rules is None else enabled_rules)
    features = extract_features(dom, evidence)
    has_rules = []
    no_rules = []
    for rule in RULES:
        if rule['id'] not in active:
            continue
        if rule_matches(features, rule):
            votes = no_rules if rule['label'] == 'NO_QUALITY' else has_rules
            votes.append(rule['id'])
    # Exact system pages provide stronger evidence than the visual/layout rules.
    # Keep the ordinary conflict path for every other pair of opposing votes.
    blocking = [rule_id for rule_id in no_rules
                if RULE_BY_ID[rule_id].get('priority') == 'blocking_no']
    if blocking:
        return {'label': 'NO_QUALITY', 'reason': '+'.join(sorted(blocking))}
    return resolve_rule_votes(has_rules, no_rules)


def screenshot_features(path):
    """Optional offline visual evidence; absent Pillow/artifact leaves rules abstaining."""
    if not path:
        return {}
    try:
        import math
        from PIL import Image, ImageStat
    except ImportError:
        return {}
    try:
        with Image.open(path) as image:
            gray = image.convert('RGB').resize((32, 32), Image.Resampling.BICUBIC).convert('L')
            hist = gray.histogram()
            count = 1024
            return {
                'screenshot_std': ImageStat.Stat(gray).stddev[0],
                'screenshot_entropy': -sum((v / count) * math.log2(v / count) for v in hist if v),
                'screenshot_uniform': max(hist) / count,
            }
    except (OSError, ValueError, Image.DecompressionBombError):
        return {}


def extract_features(dom, evidence=None):
    """Explainable content, interaction, template and optional visual evidence."""
    import re
    from collections import Counter
    evidence = evidence or {}
    quality = evidence.get('evidence_quality')
    if not isinstance(quality, dict):
        quality = {}
    visible = dom.get('visible_text', '')
    nodes = _structure(dom)
    tags = Counter(str(node.get('tag', '')).casefold() for node in nodes)
    words = re.findall(r"[^\W\d_]+", _text(visible), re.UNICODE)
    counts = Counter(words)
    links = dom.get('links', [])
    inputs = dom.get('inputs', [])
    buttons = dom.get('buttons', [])
    text = _text(str(dom.get('title', '')) + ' ' + visible)
    link_chars = sum(len(_text(link.get('text'))) for link in links if isinstance(link, dict))
    signatures = {
        'challenge': ('performing security verification', 'checking your browser', 'verify you are human', 'verify you are not a robot', 'just a moment', 'enable javascript and cookies', 'client challenge'),
        'access_error': ('access denied', 'err_blocked_by_client', 'blocked by chromium', 'you have been blocked', 'permission to access', 'geographic restriction'),
        'server_error': ('not found', 'service unavailable', 'application error', 'bad gateway', 'page cannot be displayed', 'error code', 'something went wrong', 'mysql extension', 'server error'),
        'placeholder': ('under construction', 'coming soon', 'default webpage', 'domain default page', 'this domain is parked', 'a brand new domain', 'site is waiting for content', 'this is your first post', 'welcome to nginx', 'apache2 default page'),
        'non_site_document': ('version: stsv1', 'clientconfig', 'requires the adobe flash player', 'mta-sts policy'),
        'directory': ('index of /', 'last modified'),
        'loading': ('loading', 'please wait', 'redirecting'),
    }
    result = {
        'chars': len(visible.strip()), 'nodes': len(nodes), 'links': len(links),
        'inputs': len(inputs), 'buttons': len(buttons), 'forms': len(dom.get('forms', [])),
        'images': tags['img'], 'iframes': tags['iframe'], 'canvas': tags['canvas'],
        'scripts': tags['script'], 'headings': sum(tags[tag] for tag in ('h1','h2','h3','h4','h5','h6')),
        'paragraphs': tags['p'], 'list_items': tags['li'], 'tables': tags['table'],
        'title_empty': not bool(_text(dom.get('title'))), 'title_chars': len(_text(dom.get('title'))),
        'unique_ratio': len(counts) / max(1, len(words)), 'word_count': len(words),
        'top_word_share': sum(v for _, v in counts.most_common(5)) / max(1, len(words)),
        'text_per_node': len(visible.strip()) / max(1, len(nodes)),
        'link_text_share': link_chars / max(1, len(visible.strip())),
        'descriptive_links': sum(len(_text(a.get('text'))) >= 12 for a in links if isinstance(a, dict)),
        'auth_actions': sum(any(phrase in _text(a.get('text')) for phrase in ('sign in', 'log in', 'login', 'đăng nhập')) for a in links + buttons if isinstance(a, dict)),
        'password_inputs': sum(a.get('type') == 'password' for a in inputs if isinstance(a, dict)),
        'text_inputs': sum(a.get('type', 'text') in ('text','email','tel','search','password') for a in inputs if isinstance(a, dict)),
        'meta_description_chars': sum(len(str(m.get('content', ''))) for m in dom.get('meta', []) if isinstance(m, dict) and str(m.get('name','')).lower() == 'description'),
        'capture_partial': evidence.get('capture_status') == 'PARTIAL',
        'http_error': isinstance(evidence.get('navigation_status'), int) and evidence['navigation_status'] >= 400,
        'blank_hint': quality.get('likely_blank_screenshot') is True,
        'text': text,
        'http_forbidden_page': evidence.get('navigation_status') == 403
            and _text(visible) in ('403 forbidden', '403 - forbidden'),
        'technical_domain_page': isinstance(evidence.get('navigation_status'), int)
            and evidence['navigation_status'] >= 400
            and 'technical domain' in _text(visible)
            and len(visible.strip()) <= 1000,
        'maintenance_only_page': len(visible.strip()) <= 350
            and ('site will be available soon' in _text(visible))
            and any(phrase in _text(str(dom.get('title', '')) + ' ' + visible)
                    for phrase in ('maintenance', 'wartungsmodus', 'under maintenance')),
        'rich_interactive_content': len(visible.strip()) >= 1000
            and len(links) >= 20 and len(inputs) >= 3 and len(nodes) >= 30,
    }
    for name, phrases in signatures.items():
        result[name] = sum(phrase in text for phrase in phrases)
    result.update(evidence.get('screenshot_features', {}))
    return result


def rule_matches(features, rule):
    """A rule is an AND, with optional explicit groups of exclusion conditions."""
    return (all(_matches(features, term) for term in rule['terms'])
            and not any(all(_matches(features, term) for term in group)
                        for group in rule.get('exclusions', [])))


def _matches(features, term):
    value = features.get(term['feature'])
    expected = term['value']
    if term['op'] == 'contains_all':
        return isinstance(value, str) and all(phrase in value for phrase in expected)
    if value is None:
        return False
    if term['op'] == '<=':
        return value <= expected
    if term['op'] == '>=':
        return value >= expected
    if term['op'] == '>':
        return value > expected
    if term['op'] == '<':
        return value < expected
    return value == expected if term['op'] == '==' else False
