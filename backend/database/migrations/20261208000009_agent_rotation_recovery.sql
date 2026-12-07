ALTER TABLE agent_certificates
    ADD COLUMN rotation_csr_hash bytea CHECK (octet_length(rotation_csr_hash) = 32),
    ADD COLUMN replacement_certificate_pem text,
    ADD CHECK ((rotation_csr_hash IS NULL) = (replacement_certificate_pem IS NULL));

CREATE OR REPLACE FUNCTION guard_asset_status_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.asset_type <> NEW.asset_type THEN
        RAISE EXCEPTION 'asset type is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.asset_type = 'server' AND OLD.status IS DISTINCT FROM NEW.status AND NOT (
        (OLD.status = 'pending_enrollment' AND NEW.status = 'active')
        OR (OLD.status = 'active' AND NEW.status IN ('offline', 'revoked'))
        OR (OLD.status = 'offline' AND NEW.status IN ('active', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'invalid server asset transition' USING ERRCODE = '23514';
    END IF;
    IF NEW.asset_type <> 'server' AND OLD.identifier IS DISTINCT FROM NEW.identifier THEN
        NEW.verification_status := 'pending_verification';
    END IF;
    RETURN NEW;
END
$$;
