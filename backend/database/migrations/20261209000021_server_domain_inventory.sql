ALTER TABLE server_agents
    ADD COLUMN domain_inventory jsonb,
    ADD COLUMN domain_inventory_at timestamptz,
    ADD CONSTRAINT server_agents_domain_inventory_is_array
        CHECK (domain_inventory IS NULL OR jsonb_typeof(domain_inventory) = 'array');
