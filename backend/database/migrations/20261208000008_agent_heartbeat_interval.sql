ALTER TABLE server_agents ADD COLUMN heartbeat_interval_seconds integer NOT NULL DEFAULT 60
    CHECK (heartbeat_interval_seconds BETWEEN 30 AND 60);

ALTER TABLE agent_certificates
    ADD COLUMN superseded_at timestamptz;
