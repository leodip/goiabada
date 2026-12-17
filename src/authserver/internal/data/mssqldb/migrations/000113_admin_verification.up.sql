-- New and upgraded deployments trust eligible remembered sign-ins by default.
ALTER TABLE [settings] ADD [admin_verification] NVARCHAR(16) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL
    CONSTRAINT [df_settings_admin_verification] DEFAULT 'trust';
