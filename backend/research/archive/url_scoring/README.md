# Archived URL and Vietnam ML scoring

This directory preserves the old phishing URL/domain and Vietnam relevance inference implementation, copied JavaScript feature extractors, model weights, vectorizer, and their manifest for historical research.

Nothing in the ViPhish App, collection pipeline, Reviewer, dashboard, or API imports this package. The original model artifacts remain unchanged. Dependencies are listed here only for an explicit offline research reproduction:

```sh
python -m pip install -r backend/research/archive/url_scoring/requirements.txt
python -B -c 'from backend.research.archive.url_scoring.scorer import URLScorer; print(URLScorer().score_batch(["https://example.test/"]))'
```

This invocation is a research-only entry point and must not be used in collection or application workflows.
