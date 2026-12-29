<?php

/*
 * Updates the extension on this server to the latest release on GitHub.
 * The address is fixed here on purpose: a job from the panel can start an update, but it can not choose
 * the source or the version.
 */
class ispconfig_fail2ban_manager_updater {

	const RELEASES = 'https://github.com/devilofhell87/ispconfig_fail2ban_manager/releases';
	const CHECK_INTERVAL = 3600;
	const MAX_SIZE = 20971520;

	/** Version of the latest release, false when it can not be determined */
	public function latest() {
		//* GitHub answers with a redirect to .../releases/tag/v<version>
		$curl = $this->request(self::RELEASES.'/latest', 20);
		curl_setopt($curl, CURLOPT_NOBODY, true);
		curl_exec($curl);
		$target = (string)curl_getinfo($curl, CURLINFO_REDIRECT_URL);
		return preg_match('#^'.preg_quote(self::RELEASES, '#').'/tag/v(\d+\.\d+\.\d+)$#D', $target, $match) ? $match[1] : false;
	}

	/** The same for the report of the master: asks GitHub once an hour, '' when nothing is known yet */
	public function latestCached() {
		$file = ISPC_ROOT_PATH.'/temp/ispconfig_fail2ban_manager_release.json';
		$known = is_file($file) ? json_decode((string)file_get_contents($file), true) : null;
		if(!is_array($known) || !isset($known['checked'], $known['version'])) $known = array('checked' => 0, 'version' => '');
		if(abs(time() - $known['checked']) >= self::CHECK_INTERVAL) {
			$latest = $this->latest();
			$known = array('checked' => time(), 'version' => $latest === false ? $known['version'] : $latest);
			file_put_contents($file, json_encode($known));
		}
		return $known['version'];
	}

	/** Returns array(state, code) like the jobs of ispconfig_fail2ban_manager */
	public function update() {
		$version = $this->latest();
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
		if(!$this->download(self::RELEASES.'/download/v'.$version.'/'.$name.'-'.$version.'.tar.gz', $package)) return array('error', 'update_download');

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
		$handle = fopen($file, 'wb');
		if(!$handle) return false;
		$curl = $this->request($url, 300);
		//* the files of a release are on another host
		curl_setopt($curl, CURLOPT_FOLLOWLOCATION, true);
		curl_setopt($curl, CURLOPT_MAXREDIRS, 5);
		curl_setopt($curl, CURLOPT_FILE, $handle);
		curl_setopt($curl, CURLOPT_MAXFILESIZE, self::MAX_SIZE);
		$ok = curl_exec($curl);
		return fclose($handle) && $ok;
	}

	/** HTTPS only, curl checks the certificate */
	private function request($url, $timeout) {
		$curl = curl_init($url);
		curl_setopt($curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_FAILONERROR, true);
		curl_setopt($curl, CURLOPT_CONNECTTIMEOUT, 10);
		curl_setopt($curl, CURLOPT_TIMEOUT, $timeout);
		curl_setopt($curl, CURLOPT_USERAGENT, 'ispconfig_fail2ban_manager');
		return $curl;
	}

	private function remove($dir) {
		global $app;

		if(is_dir($dir)) $app->system->exec_safe('rm -rf ?', $dir);
	}

}
