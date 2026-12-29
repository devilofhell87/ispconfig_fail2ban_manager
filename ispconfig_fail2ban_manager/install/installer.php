<?php

/*
 * Installer class of the extension, called by the ISPConfig extension framework.
 * Database tables and rights are handled by the framework (install_master.sql, master_grants.list).
 */
class ispconfig_fail2ban_manager_installer extends extension_installer_base {

	public function enable($name = 'ispconfig_fail2ban_manager') {
		global $app;

		return $app->extension_installer->enable_files('ispconfig_fail2ban_manager');
	}

	public function disable($name = 'ispconfig_fail2ban_manager') {
		global $app;

		//* take back the whitelist entries this extension added to the running fail2ban
		$class_file = $this->extension_basedir.'/ispconfig_fail2ban_manager/server/ispconfig_fail2ban_manager.inc.php';
		if(is_file($class_file)) {
			//* a job of the same server run may have loaded the installed copies already
			if(!class_exists('fail2ban_net', false)) require_once $this->extension_basedir.'/ispconfig_fail2ban_manager/lib/fail2ban_net.inc.php';
			if(!class_exists('ispconfig_fail2ban_manager', false)) require_once $class_file;
			$app->uses('system');
			$manager = new ispconfig_fail2ban_manager();
			$manager->removeWhitelist();
		}

		return $app->extension_installer->disable_files('ispconfig_fail2ban_manager');
	}

	public function uninstall() {
		global $app, $conf;

		$app->dbmaster->query('DELETE FROM `monitor_data` WHERE `type` = ? AND `server_id` = ?', 'ispconfig_fail2ban_manager', $conf['server_id']);
	}

}
