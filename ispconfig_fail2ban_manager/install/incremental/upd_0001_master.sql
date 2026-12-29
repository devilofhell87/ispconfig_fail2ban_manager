-- 1.7.0: the extension was called fail2ban_manager before
DELETE FROM `sys_extension_grant` WHERE `extension` = 'fail2ban_manager';
UPDATE `sys_remoteaction` SET `action_type` = CONCAT('ispconfig_', `action_type`) WHERE `action_type` LIKE 'fail2ban\_manager\_%' AND `action_state` != 'pending';
RENAME TABLE `fail2ban_manager_whitelist` TO `ispconfig_fail2ban_manager_whitelist`;
