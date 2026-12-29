<?php

/*
 * Updates the extension on this server to the latest release on GitHub.
 * A job from the panel can start an update, but it can not choose the source or the version.
 */
class ispconfig_fail2ban_manager_updater {

	const CHECK_INTERVAL = 3600;
	const MESSAGE = 'ispconfig_fail2ban_manager:update';
	const MAX_SIZE = 20971520;

	/** Version of the latest release for the report of the master: asks GitHub once an hour, '' when nothing is known yet */
	public function latestCached() {
		global $app;

		$app->uses('fail2ban_release');
		$file = ISPC_ROOT_PATH.'/temp/ispconfig_fail2ban_manager_release.json';
		$known = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
		if(!is_array($known) || !isset($known['checked'], $known['version'])) $known = array('checked' => 0, 'version' => '');
		$before = $known += array('notified' => '');
		if(abs(time() - $known['checked']) >= self::CHECK_INTERVAL) {
			$latest = $app->fail2ban_release->latest();
			$known['checked'] = time();
			if($latest !== false) $known['version'] = $latest;
		}
		//* once for every new version. Saved before: a problem with the mail must not repeat it every minute.
		$known['notified'] = version_compare($known['version'], fail2ban_net::VERSION, '>') ? $known['version'] : '';
		if($known !== $before) file_put_contents($file, json_encode($known));
		if($known['notified'] !== $before['notified']) $this->notify($known['notified']);
		return $known['version'];
	}

	/** Tell the administrator about a new version: message on the home page of the panel and email. $version = '' takes the message back. */
	private function notify($version) {
		global $app;

		$app->uses('message');
		$app->message->hide_by_message_relation(self::MESSAGE);
		if($version == '') return;
		$text = 'Fail2ban: version '.$version.' of the extension is available, this server has '.fail2ban_net::VERSION.'. Install it under Monitor > Fail2ban > Updates.';
		//* user 1 is the administrator, clients do not see the message
		$app->message->add($text, 'info', 1, 1, self::MESSAGE);
		$this->mail($version, $text);
	}

	/** To the administrator address of the system configuration, like the other mails of the panel */
	private function mail($version, $text) {
		global $app, $conf;

		$app->uses('getconf,functions');
		$config = $app->getconf->get_global_config('mail');
		$to = isset($config['admin_mail']) ? trim($config['admin_mail']) : '';
		if(!filter_var($to, FILTER_VALIDATE_EMAIL) || !empty($conf['demo_mode'])) return;
		$from = !empty($config['server_sender_mail']) ? $config['server_sender_mail'] : $to;
		$server = $app->dbmaster->queryOneRecord('SELECT server_name FROM server WHERE server_id = ?', $conf['server_id']);
		$app->functions->mail($to, 'Fail2ban extension: version '.$version.' is available',
			$text."\n\nServer: ".$server['server_name']."\nChanges: ".fail2ban_release::URL.'/tag/v'.$version."\n", $from);
	}

	/** Returns array(state, code) like the jobs of ispconfig_fail2ban_manager */
	public function update() {
		global $app;

		$app->uses('fail2ban_release');
		$version = $app->fail2ban_release->latest();
		if($version === false) return array('error', 'update_no_release');
		if(version_compare($version, fail2ban_net::VERSION, '<=')) return array('warning', 'update_current');

		//* server/temp belongs to root
		$dir = ISPC_ROOT_PATH.'/temp/ispconfig_fail2ban_manager_update';
		$this->remove($dir);
		if(!mkdir($dir, 0700)) return array('error', 'update_download');
		try {
			return $this->install($version, $dir);
		} finally {
			$this->remove($dir);
		}
	}

	private function install($version, $dir) {
		global $app;

		$name = 'ispconfig_fail2ban_manager';
		$package = $dir.'/package.tar.gz';
		if(!$this->download(fail2ban_release::URL.'/download/v'.$version.'/'.$name.'-'.$version.'.tar.gz', $package)) return array('error', 'update_download');

		$app->system->exec_safe('tar xzf ? -C ? --no-same-owner 2>&1', $package, $dir);
		$source = $dir.'/'.$name;
		if($app->system->last_exec_retcode() != 0 || !is_file($source.'/install.sh') || !is_file($source.'/setup.php')
			|| trim((string)@file_get_contents($source.'/'.$name.'/version')) !== $version) return array('error', 'update_package');

		//* a process of its own, this one still runs the old version. A failed update restores the old version.
		$app->system->exec_safe('bash ? 2>&1', $source.'/install.sh');
		$ok = $app->system->last_exec_retcode() == 0;
		$app->log('ispconfig_fail2ban_manager: update from '.fail2ban_net::VERSION.' to '.$version.': '.implode(' | ', $app->system->last_exec_out()), $ok ? LOGLEVEL_DEBUG : LOGLEVEL_WARN);
		return $ok ? array('ok', 'updated') : array('error', 'update_failed');
	}

	private function download($url, $file) {
		global $app;

		$handle = fopen($file, 'wb');
		if(!$handle) return false;
		$curl = $app->fail2ban_release->request($url, 300);
		//* the files of a release are on another host
		curl_setopt($curl, CURLOPT_FOLLOWLOCATION, true);
		curl_setopt($curl, CURLOPT_MAXREDIRS, 5);
		curl_setopt($curl, CURLOPT_FILE, $handle);
		curl_setopt($curl, CURLOPT_MAXFILESIZE, self::MAX_SIZE);
		$ok = curl_exec($curl);
		return fclose($handle) && $ok;
	}

	private function remove($dir) {
		global $app;

		if(is_dir($dir)) $app->system->exec_safe('rm -rf ?', $dir);
	}

}
