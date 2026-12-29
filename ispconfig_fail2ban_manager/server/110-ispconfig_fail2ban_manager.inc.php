<?php

/*
 * Applies the whitelist and reports the banned addresses of this server to the master, every minute.
 */
class cronjob_ispconfig_fail2ban_manager extends cronjob {

	protected $_schedule = '* * * * *';
	protected $_run_at_new = true;
	protected $_max_runtime = 600;

	public function onRunJob() {
		global $app;

		$app->uses('system,fail2ban_net,ispconfig_fail2ban_manager');
		$app->ispconfig_fail2ban_manager->syncWhitelist();
		$app->ispconfig_fail2ban_manager->report();

		parent::onRunJob();
	}

}
