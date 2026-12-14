-- Keep the id after a cipher is deleted so the Send purge job can log and notify its owner.
ALTER TABLE sends ADD COLUMN cipher_uuid CHAR(36);
ALTER TABLE sends ADD COLUMN policy_disabled BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX idx_sends_cipher_uuid ON sends (cipher_uuid);

-- Item Sends can hold up to 500,000 characters plus metadata.
ALTER TABLE sends MODIFY data MEDIUMTEXT NOT NULL;
