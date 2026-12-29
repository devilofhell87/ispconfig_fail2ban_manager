<?php

/*
 * Runs the ban, unban and log jobs the panel queued in sys_remoteaction for this server.
 */
class ispconfig_fail2ban_manager_plugin {

	var $plugin_name = 'ispconfig_fail2ban_manager_plugin';
	var $class_name  = 'ispconfig_fail2ban_manager_plugin';

	function onInstall() {
		return true;
	}

	function onLoad() {
		global $app;

		$app->plugins->registerAction('ispconfig_fail2ban_manager_ban', $this->plugin_name, 'run');
		$app->plugins->registerAction('ispconfig_fail2ban_manager_unban', $this->plugin_name, 'run');
		$app->plugins->registerAction('ispconfig_fail2ban_manager_log', $this->plugin_name, 'run');
	}

	//* An exception must not leave this function: the core would run the same job again every minute
	function run($action_name, $param) {
		global $app, $conf;

		try {
			$app->uses('system,fail2ban_net,ispconfig_fail2ban_manager');
			$job = json_decode((string)$param, true);
			if(!is_array($job) || !isset($job['ip'], $job['jail']) || !is_string($job['ip']) || !is_string($job['jail'])) {
				$result = array('error', 'invalid_job');
			} elseif($action_name == 'ispconfig_fail2ban_manager_ban') {
				$result = $app->ispconfig_fail2ban_manager->ban($job['ip'], $job['jail']);
			} elseif($action_name == 'ispconfig_fail2ban_manager_log') {
				$result = $app->ispconfig_fail2ban_manager->searchLog($job['ip']);
			} else {
				$result = $app->ispconfig_fail2ban_manager->unban($job['ip'], $job['jail']);
			}
			//* the parameter contains a random id, so it identifies the job
			$app->dbmaster->query('UPDATE sys_remoteaction SET response = ? WHERE server_id = ? AND action_type = ? AND action_param = ?', $result[1], $conf['server_id'], $action_name, $param);
			if($action_name == 'ispconfig_fail2ban_manager_log' && $result[0] == 'ok') return 'ok';
			$app->log('ispconfig_fail2ban_manager: '.$action_name.' '.$param.': '.$result[0].' '.$result[1], $result[0] == 'error' ? LOGLEVEL_WARN : LOGLEVEL_DEBUG);
			$app->ispconfig_fail2ban_manager->report();
			return $result[0];
		} catch(Throwable $e) {
			$app->log('ispconfig_fail2ban_manager: '.$action_name.' failed: '.$e->getMessage(), LOGLEVEL_WARN);
			return 'error';
		}
	}

}
