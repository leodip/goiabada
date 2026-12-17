ALTER TABLE clients ADD COLUMN disabled_sign_in_methods TEXT NOT NULL DEFAULT '[]';
