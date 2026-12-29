-- 1.10.2: the users who requested the permanent bans, for older bans from the jobs that are still there
CREATE TABLE IF NOT EXISTS `ispconfig_fail2ban_manager_ban` (
  `server_id` int(11) unsigned NOT NULL DEFAULT 0,
  `ip` varchar(43) NOT NULL DEFAULT '' COMMENT 'address or network in CIDR notation',
  `created_by` varchar(64) NOT NULL DEFAULT '',
  PRIMARY KEY (`server_id`,`ip`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='who requested the permanent bans';
REPLACE INTO `ispconfig_fail2ban_manager_ban` (`server_id`, `ip`, `created_by`) SELECT j.`server_id`, LEFT(REPLACE(SUBSTRING_INDEX(SUBSTRING_INDEX(j.`action_param`, '"ip":"', -1), '"', 1), '\\/', '/'), 43), u.`username` FROM `sys_remoteaction` j JOIN `sys_user` u ON u.`userid` = j.`sys_userid` WHERE j.`action_type` = 'ispconfig_fail2ban_manager_ban' AND j.`action_state` = 'ok' AND j.`action_param` LIKE '%"jail":"permanent-ban"%' ORDER BY j.`action_id`;
