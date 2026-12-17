ALTER TABLE [clients] ADD [disabled_sign_in_methods] NVARCHAR(MAX) COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8 NOT NULL
    CONSTRAINT [df_clients_disabled_sign_in_methods] DEFAULT '[]';
