-- secAnoD Event Store schema v1 (architecture.md §4).
-- Every row carries uc and data_class. Payload columns keep the original JSON/STIX document.

CREATE TABLE IF NOT EXISTS alerts (
    ts TIMESTAMP,
    stix_id SYMBOL,
    rule_id SYMBOL,
    priority SYMBOL,
    src SYMBOL,
    dst SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    payload VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY WAL
DEDUP UPSERT KEYS(ts, stix_id);

ALTER TABLE alerts DEDUP ENABLE UPSERT KEYS(ts, stix_id);

CREATE TABLE IF NOT EXISTS detections (
    ts TIMESTAMP,
    event_id SYMBOL,
    detection_id SYMBOL,
    label SYMBOL,
    confidence DOUBLE,
    entity SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    payload VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS windows (
    ts TIMESTAMP,
    entity SYMBOL,
    signal SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    window_end TIMESTAMP,
    features VARCHAR,
    event_id SYMBOL
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS baselines (
    ts TIMESTAMP,
    entity SYMBOL,
    signal SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    version LONG,
    status SYMBOL,
    parameters VARCHAR,
    rare_events VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS xai_reports (
    ts TIMESTAMP,
    report_id SYMBOL,
    alert_ref SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    payload VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS feedback (
    ts TIMESTAMP,
    feedback_id SYMBOL,
    type SYMBOL,
    alert_id SYMBOL,
    rule_id SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    reason VARCHAR,
    evidence_ref VARCHAR,
    payload VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS training_samples (
    ts TIMESTAMP,
    sample_id SYMBOL,
    label SYMBOL,
    dataset_version SYMBOL,
    source SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    features VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;

CREATE TABLE IF NOT EXISTS audit (
    ts TIMESTAMP,
    change_id SYMBOL,
    object SYMBOL,
    action SYMBOL,
    operator SYMBOL,
    uc SYMBOL,
    data_class SYMBOL,
    justification VARCHAR,
    expiry TIMESTAMP,
    payload VARCHAR
) TIMESTAMP(ts) PARTITION BY DAY;
