CREATE TABLE IF NOT EXISTS `ispconfig_fail2ban_manager_whitelist` (
  `whitelist_id` int(11) unsigned NOT NULL AUTO_INCREMENT,
  `server_id` int(11) unsigned NOT NULL DEFAULT 0 COMMENT '0 = all servers',
  `ip` varchar(43) NOT NULL DEFAULT '' COMMENT 'address or network in CIDR notation',
  `note` varchar(255) NOT NULL DEFAULT '',
  `created_by` varchar(64) NOT NULL DEFAULT '',
  `created` int(11) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`whitelist_id`),
  UNIQUE KEY `server_ip` (`server_id`,`ip`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS `ispconfig_fail2ban_manager_ban` (
  `server_id` int(11) unsigned NOT NULL DEFAULT 0,
  `ip` varchar(43) NOT NULL DEFAULT '' COMMENT 'address or network in CIDR notation',
  `created_by` varchar(64) NOT NULL DEFAULT '',
  PRIMARY KEY (`server_id`,`ip`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='who requested the permanent bans';
