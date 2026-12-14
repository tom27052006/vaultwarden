-- Earlier servers cannot read type 2. Like the Custom role migration, stop before dropping data.
CREATE TEMPORARY TABLE item_send_downgrade (blocked_by VARCHAR(255) NOT NULL PRIMARY KEY);
INSERT INTO item_send_downgrade VALUES ('Retire Item Sends before downgrading or restore the pre-upgrade backup');
INSERT INTO item_send_downgrade
    SELECT 'Retire Item Sends before downgrading or restore the pre-upgrade backup'
    FROM sends WHERE atype = 2 LIMIT 1;
DROP TABLE item_send_downgrade;

DROP INDEX idx_sends_cipher_uuid;
ALTER TABLE sends DROP COLUMN policy_disabled;
ALTER TABLE sends DROP COLUMN cipher_uuid;
