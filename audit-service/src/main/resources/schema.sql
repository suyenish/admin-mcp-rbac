CREATE TABLE IF NOT EXISTS audit_events (
    seq        BIGINT       PRIMARY KEY,
    event_id   VARCHAR(36)  NOT NULL UNIQUE,
    ts         VARCHAR(40)  NOT NULL,
    actor_id   VARCHAR(200) NOT NULL,
    tool       VARCHAR(100) NOT NULL,
    outcome    VARCHAR(16)  NOT NULL,
    event_json CLOB         NOT NULL,
    prev_hash  CHAR(64)     NOT NULL,
    hash       CHAR(64)     NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events (tool);
