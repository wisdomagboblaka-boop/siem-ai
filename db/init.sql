-- Schéma initial SIEM-AI : alertes détectées + actions prises
-- Ce fichier est exécuté automatiquement par l'image Postgres officielle
-- au tout premier démarrage du conteneur (dossier /docker-entrypoint-initdb.d/)

CREATE TABLE IF NOT EXISTS alerts (
    id              SERIAL PRIMARY KEY,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_timestamp TIMESTAMPTZ,                  -- timestamp de l'événement Suricata/backend
    src_ip          TEXT,
    dest_ip         TEXT,
    event_type      TEXT,                         -- 'network' ou 'email'
    signature       TEXT,                         -- ex: "EXFILTRATION Possible tunnel DNS"
    threat_level    TEXT,                         -- NORMAL / LOW / MEDIUM / HIGH / CRITICAL
    threat_score    NUMERIC,
    raw_data        JSONB                          -- résultat complet renvoyé par backend-ia
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at   ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_threat_level ON alerts (threat_level);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip       ON alerts (src_ip);

CREATE TABLE IF NOT EXISTS actions (
    id            SERIAL PRIMARY KEY,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    alert_id      INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    action_type   TEXT NOT NULL,                  -- block_ip / unblock_ip / isolate_host / apply_update ...
    target_ip     TEXT,
    status        TEXT NOT NULL,                  -- success / failed / pending
    triggered_by  TEXT NOT NULL,                  -- 'auto' ou 'admin'
    detail        TEXT
);

CREATE INDEX IF NOT EXISTS idx_actions_created_at ON actions (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_actions_alert_id   ON actions (alert_id);
