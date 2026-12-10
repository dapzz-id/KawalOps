ALTER TABLE server_agents
    ADD COLUMN browser_ssh_agent_relay boolean NOT NULL DEFAULT false,
    ADD COLUMN browser_ssh_host_pin text CHECK (browser_ssh_host_pin ~ '^SHA256:[A-Za-z0-9+/]{43}$');

ALTER TABLE managed_ssh_connections ADD COLUMN agent_relay boolean NOT NULL DEFAULT false;
