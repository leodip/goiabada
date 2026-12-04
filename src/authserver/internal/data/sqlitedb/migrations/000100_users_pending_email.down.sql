-- Reverses migration 000100 (#947 decision 13): drops users.pending_email and nothing else.
-- Any verification code stored for a pending change was sealed with its address, so an older
-- release refuses it as a wrong code while ordinary verification codes keep working.
ALTER TABLE users DROP COLUMN pending_email;
