-- Global login identities hold tenant locators. A locator grants no access:
-- the membership must still be verified inside that tenant's RLS transaction.
CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text NOT NULL UNIQUE CHECK (email = lower(btrim(email)) AND email <> ''),
    password_hash text NOT NULL,
    tenant_locators uuid[] NOT NULL DEFAULT '{}',
    last_active_tenant_id uuid,
    session_version bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (last_active_tenant_id IS NULL OR last_active_tenant_id = ANY (tenant_locators))
);

CREATE TABLE mfa_factors (
    user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_encrypted bytea NOT NULL CHECK (octet_length(secret_encrypted) > 0),
    recovery_codes_encrypted bytea,
    enabled_at timestamptz,
    last_used_step bigint CHECK (last_used_step >= 0),
    CHECK (enabled_at IS NULL OR recovery_codes_encrypted IS NOT NULL)
);

CREATE TABLE tenant_memberships (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    user_id uuid NOT NULL REFERENCES users (id),
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'security_analyst', 'devops', 'read_only_auditor')),
    status text NOT NULL CHECK (status IN ('active', 'invited', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE user_sessions (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    session_version bigint NOT NULL,
    mfa_verified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_memberships (tenant_id, user_id),
    CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX tenant_active_owner_idx ON tenant_memberships (tenant_id)
WHERE role = 'owner' AND status = 'active';

CREATE INDEX user_sessions_membership_idx ON user_sessions (tenant_id, user_id)
WHERE revoked_at IS NULL;

SELECT app_enable_tenant_rls('tenant_memberships');
SELECT app_enable_tenant_rls('user_sessions');

GRANT SELECT, INSERT, UPDATE ON users, tenant_memberships, user_sessions TO kawalops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_factors TO kawalops_app;
