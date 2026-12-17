-- Deployment-wide ordered sign-in method choices per authentication level (#1110 decision 2).
-- See the sqlite migration of the same number for defaults and rolling-upgrade behavior.
-- NVARCHAR(MAX) with the project's case- and accent-sensitive UTF-8 collation matches
-- brands.footer_links (#283), and named default constraints allow clean rollback.
ALTER TABLE [settings] ADD [sign_in_methods_level_1] NVARCHAR(MAX) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL
    CONSTRAINT [df_settings_sign_in_methods_level_1] DEFAULT '["pwd"]';
ALTER TABLE [settings] ADD [sign_in_methods_level_2] NVARCHAR(MAX) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL
    CONSTRAINT [df_settings_sign_in_methods_level_2] DEFAULT '["otp"]';
