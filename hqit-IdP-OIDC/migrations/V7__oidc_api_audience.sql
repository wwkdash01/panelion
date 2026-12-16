-- NULL audience keeps pre-upgrade credentials login-only.
ALTER TABLE identity_code ALTER COLUMN scope TYPE text, ADD COLUMN api_audience text;
ALTER TABLE identity_oidc_refresh ALTER COLUMN scope TYPE text, ADD COLUMN api_audience text;
ALTER TABLE identity_token ADD COLUMN scope text, ADD COLUMN api_audience text;
