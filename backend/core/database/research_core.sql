CREATE TABLE collection_types (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT
);

CREATE TABLE collections (
    id INTEGER PRIMARY KEY,
    collection_type_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    created_at TEXT NOT NULL,
    review_stage INTEGER NOT NULL DEFAULT 0 CHECK (review_stage BETWEEN 0 AND 3),
    FOREIGN KEY (collection_type_id) REFERENCES collection_types(id)
);
CREATE INDEX idx_collections_type ON collections(collection_type_id);

CREATE TABLE urls (
    id INTEGER PRIMARY KEY,
    normalized_url TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    registered_domain TEXT
);
CREATE INDEX idx_urls_registered_domain ON urls(registered_domain);

CREATE TABLE samples (
    id INTEGER PRIMARY KEY,
    collection_id INTEGER NOT NULL,
    url_id INTEGER NOT NULL,
    original_url TEXT NOT NULL,
    html_path TEXT,
    dom_path TEXT,
    text_path TEXT,
    screenshot_path TEXT,
    metadata_path TEXT,
    collected_at TEXT NOT NULL,
    FOREIGN KEY (collection_id) REFERENCES collections(id),
    FOREIGN KEY (url_id) REFERENCES urls(id),
    CHECK ((html_path IS NOT NULL AND trim(html_path) <> '') OR
           (dom_path IS NOT NULL AND trim(dom_path) <> ''))
);
CREATE INDEX idx_samples_collection ON samples(collection_id);
CREATE INDEX idx_samples_url ON samples(url_id);
CREATE INDEX idx_samples_collected_at ON samples(collected_at);
CREATE UNIQUE INDEX idx_samples_collection_original_url
    ON samples(collection_id,original_url);

CREATE TABLE sample_labels (
    sample_id INTEGER NOT NULL,
    stage TEXT NOT NULL,
    label TEXT,
    comment TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (sample_id, stage),
    FOREIGN KEY (sample_id) REFERENCES samples(id),
    CHECK (stage IN ('A','B','C','D')),
    CHECK (label IS NOT NULL OR comment IS NOT NULL),
    CHECK (label IS NULL OR
        (stage='A' AND label IN ('QUALITY','NO_QUALITY')) OR
        (stage='B' AND label IN ('VN_RELEVANT','NOT_VN_RELEVANT','UNDETERMINED')) OR
        (stage='C' AND label IN ('PHISHING','SAFE','GAMBLING','OTHER','UNLABELED')) OR
        (stage='D' AND label IN ('INCLUDE','EXCLUDE','PENDING'))
    )
);
CREATE INDEX idx_sample_labels_stage_label_sample_id ON sample_labels(stage,label,sample_id);

CREATE TABLE sample_errors (
    id INTEGER PRIMARY KEY,
    collection_id INTEGER NOT NULL,
    original_url TEXT NOT NULL,
    error_stage TEXT NOT NULL,
    error_code TEXT,
    error_message TEXT,
    http_status INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (collection_id) REFERENCES collections(id),
    CHECK (length(trim(error_stage)) > 0),
    CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599)
);
CREATE INDEX idx_sample_errors_collection_stage_created
    ON sample_errors(collection_id,error_stage,created_at);
CREATE INDEX idx_sample_errors_collection_created
    ON sample_errors(collection_id,created_at DESC,id DESC);

CREATE TRIGGER sample_labels_require_upstream_insert
BEFORE INSERT ON sample_labels
WHEN (NEW.stage='B' AND COALESCE(
        (SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY')
  OR (NEW.stage='C' AND (
        COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='B'),'') <> 'VN_RELEVANT'))
  OR (NEW.stage='D' AND (
        COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='B'),'') <> 'VN_RELEVANT'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='C'),'') = ''))
BEGIN
    SELECT RAISE(ABORT,'upstream stage not passed');
END;

CREATE TRIGGER sample_labels_require_upstream_update
BEFORE UPDATE OF label,sample_id,stage ON sample_labels
WHEN (NEW.stage='B' AND COALESCE(
        (SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY')
  OR (NEW.stage='C' AND (
        COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='B'),'') <> 'VN_RELEVANT'))
  OR (NEW.stage='D' AND (
        COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='A'),'') <> 'QUALITY'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='B'),'') <> 'VN_RELEVANT'
        OR COALESCE((SELECT label FROM sample_labels WHERE sample_id=NEW.sample_id AND stage='C'),'') = ''))
BEGIN
    SELECT RAISE(ABORT,'upstream stage not passed');
END;

CREATE TRIGGER sample_labels_invalidate_on_update
AFTER UPDATE OF label ON sample_labels
WHEN OLD.label IS NOT NEW.label
BEGIN
    DELETE FROM sample_labels
     WHERE sample_id=NEW.sample_id
       AND ((OLD.stage='A' AND stage IN ('B','C','D'))
         OR (OLD.stage='B' AND stage IN ('C','D'))
         OR (OLD.stage='C' AND stage='D'));
END;

CREATE TRIGGER sample_labels_invalidate_on_delete
AFTER DELETE ON sample_labels
BEGIN
    DELETE FROM sample_labels
     WHERE sample_id=OLD.sample_id
       AND ((OLD.stage='A' AND stage IN ('B','C','D'))
         OR (OLD.stage='B' AND stage IN ('C','D'))
         OR (OLD.stage='C' AND stage='D'));
END;
