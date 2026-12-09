-- Finance PostgreSQL managed database initialization for OpenBao dynamic credentials
CREATE TABLE IF NOT EXISTS general_ledger (
    entry_id SERIAL PRIMARY KEY,
    account_code VARCHAR(32) NOT NULL,
    description TEXT NOT NULL,
    amount_inr NUMERIC(14, 2) NOT NULL,
    approved_by VARCHAR(128) NOT NULL,
    posted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO general_ledger (account_code, description, amount_inr, approved_by) VALUES
    ('4010-CLOUD', 'Q4 Lab Compute Provisioning', 142500.00, 'priya.nair'),
    ('5020-SEC', 'Security Audit Tooling License (OSS Support)', 0.00, 'priya.nair'),
    ('6100-PAYROLL', 'Monthly Synthetic Payroll Batch', 8750000.00, 'priya.nair');

-- Non-root role template for OpenBao dynamic read-only analysts
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_finance_ro') THEN
        CREATE ROLE nexora_finance_ro NOLOGIN;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO nexora_finance_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO nexora_finance_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO nexora_finance_ro;
