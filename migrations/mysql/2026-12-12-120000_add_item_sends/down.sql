-- Earlier servers cannot read type 2. Like the Custom role migration, stop before dropping data.
DROP TEMPORARY TABLE IF EXISTS item_send_downgrade;
CREATE TEMPORARY TABLE item_send_downgrade (blocked_by VARCHAR(255) NOT NULL PRIMARY KEY);
INSERT INTO item_send_downgrade VALUES ('Retire Item Sends before downgrading or restore the pre-upgrade backup');
INSERT INTO item_send_downgrade
    SELECT 'Retire Item Sends before downgrading or restore the pre-upgrade backup'
    FROM sends WHERE atype = 2 OR OCTET_LENGTH(data) > 65535 LIMIT 1;
DROP TEMPORARY TABLE item_send_downgrade;

ALTER TABLE sends
    MODIFY data TEXT NOT NULL,
    DROP INDEX idx_sends_cipher_uuid,
    DROP COLUMN policy_disabled,
    DROP COLUMN cipher_uuid;
