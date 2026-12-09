-- HR PostgreSQL managed database initialization for OpenBao dynamic credentials
CREATE TABLE IF NOT EXISTS compensation_bands (
    band_id VARCHAR(16) PRIMARY KEY,
    department VARCHAR(64) NOT NULL,
    title VARCHAR(128) NOT NULL,
    currency VARCHAR(8) NOT NULL DEFAULT 'INR'
);

INSERT INTO compensation_bands (band_id, department, title) VALUES
    ('L3-ENG', 'IT', 'Developer'),
    ('L4-FIN', 'Finance', 'Accountant'),
    ('L5-MGR', 'HR', 'HR Manager')
ON CONFLICT (band_id) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_hr_ro') THEN
        CREATE ROLE nexora_hr_ro NOLOGIN;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO nexora_hr_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO nexora_hr_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO nexora_hr_ro;
