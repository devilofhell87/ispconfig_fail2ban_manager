DROP TABLE IF EXISTS `ispconfig_fail2ban_manager_whitelist`;
DROP TABLE IF EXISTS `ispconfig_fail2ban_manager_ban`;
DELETE FROM `sys_message` WHERE `relation` = 'ispconfig_fail2ban_manager:update';
