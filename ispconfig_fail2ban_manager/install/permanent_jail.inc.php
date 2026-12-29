<?php

/*
 * Creates and removes the fail2ban jail for the permanent bans, called by setup.php.
 * It writes one file of its own, jail.d/permanent-ban.local, and changes no other file of fail2ban.
 */
class fail2ban_permanent_jail {

	const MARK = '# Created by the ISPConfig extension ispconfig_fail2ban_manager';

	//* before 1.7.0
	const OLD_MARK = '# Created by the ISPConfig extension fail2ban_manager';

	private $jail;

	public function __construct($jail) {
		$this->jail = $jail;
		//* sbin and local directories may be missing in the PATH of cron or sudo
		putenv('PATH='.getenv('PATH').':/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin');
	}

	/** Returns array(success, message) */
	public function install() {
		if(!$this->installed()) return array(true, 'fail2ban is not installed on this server, no jail created.');
		$dir = $this->configDir();
		if($dir === false) return array(false, 'The configuration directory of fail2ban was not found, jail '.$this->jail.' not created.');

		$file = $this->file($dir);
		$old = is_file($file) ? file_get_contents($file) : false;
		if($old !== false && !$this->isOurs($old)) {
			if($this->active()) return array(true, 'Using the existing jail '.$this->jail.' from '.$file.'.');
			return array(false, $file.' exists, was not created by this extension and the jail does not run. Left unchanged.');
		}
		//* the old name in the comment is no reason to write the file and reload fail2ban
		if($old !== false && strpos($old, self::OLD_MARK) === 0 && self::MARK.substr($old, strlen(self::OLD_MARK)) === $this->content()) $old = $this->content();
		if($old === $this->content() && (!$this->running() || $this->active())) return array(true, 'Jail '.$this->jail.' was already present in '.$file.', nothing changed.');

		$done = 'Jail '.$this->jail.($old === false ? ' created in ' : ($old === $this->content() ? ' was already present in ' : ' updated in ')).$file;
		//* never leave a configuration behind that keeps fail2ban from starting
		if(!$this->run('-t', $out)) return array(false, 'The present fail2ban configuration has errors, jail '.$this->jail.' not created: '.$this->error($out));
		if(!is_dir(dirname($file)) && !mkdir(dirname($file), 0755)) return array(false, 'Unable to create '.dirname($file).'.');
		if(file_put_contents($file, $this->content()) === false) return array(false, 'Unable to write '.$file.'.');
		chmod($file, 0644);
		if(!$this->run('-t', $out)) {
			$this->restore($file, $old);
			return array(false, 'fail2ban rejects the jail '.$this->jail.', '.$file.' was taken back: '.$this->error($out));
		}

		if(!$this->running()) return array(true, $done.'. fail2ban is not running, the jail starts with it.');
		//* reload starts the new jail and keeps the bans of the others
		if(!$this->run('reload', $out) || !$this->active()) {
			$this->restore($file, $old);
			$this->run('reload', $ignored);
			return array(false, 'The jail '.$this->jail.' did not start, '.$file.' was taken back: '.$this->error($out));
		}
		return array(true, $done.($old === $this->content() ? ', started again.' : ' and started.'));
	}

	/** Returns array(success, message) */
	public function uninstall() {
		if(!$this->installed()) return array(true, '');
		$dir = $this->configDir();
		if($dir === false) return array(true, '');
		$file = $this->file($dir);
		if(!is_file($file) || !$this->isOurs(file_get_contents($file))) return array(true, '');

		if(!unlink($file)) return array(false, 'Unable to delete '.$file.'.');
		if($this->running() && !$this->run('reload', $out)) return array(false, $file.' deleted, but fail2ban did not reload: '.$this->error($out));
		return array(true, 'Jail '.$this->jail.' removed.');
	}

	private function isOurs($content) {
		return strpos($content, self::MARK) === 0 || strpos($content, self::OLD_MARK) === 0;
	}

	private function content() {
		return self::MARK."\n"
			."# Addresses banned in the panel. No log is read, a ban stays until it is removed in the panel.\n"
			."[".$this->jail."]\n"
			."enabled = true\n"
			."filter =\n"
			."backend = polling\n"
			."logpath = /dev/null\n"
			."bantime = -1\n"
			."banaction = %(banaction_allports)s\n";
	}

	private function file($dir) {
		return $dir.'/jail.d/'.$this->jail.'.local';
	}

	private function restore($file, $old) {
		if($old === false) unlink($file);
		else file_put_contents($file, $old);
	}

	/**
	 * The directory differs between systems (/etc/fail2ban, /usr/local/etc/fail2ban, ...) and the service
	 * can be started with another one: ask the running server first, then the client.
	 */
	private function configDir() {
		$candidates = array();
		exec('ps -eo args 2>/dev/null', $processes);
		foreach($processes as $process) {
			if(preg_match('/fail2ban-server\b.*?(?:\s-c\s*|\s--conf[= ])(\/\S+)/', $process, $match)) $candidates[] = $match[1];
		}
		exec('timeout 60 fail2ban-client -vv -d 2>&1', $out);
		foreach($out as $line) {
			if(preg_match('/(?:Loading|Reading) configs for \S+ under (\/.*?)\s*$/', $line, $match)) {
				$candidates[] = $match[1];
				break;
			}
		}
		foreach($candidates as $dir) {
			$dir = rtrim($dir, '/');
			if(is_file($dir.'/jail.conf') || is_file($dir.'/jail.local')) return $dir;
		}
		return false;
	}

	private function installed() {
		exec('command -v fail2ban-client', $out, $ret);
		return $ret == 0;
	}

	private function running() {
		return $this->run('ping', $out);
	}

	private function active() {
		//* a reload returns before the last jail has started
		for($i = 0; $i < 10; $i++) {
			if($this->run('status '.escapeshellarg($this->jail), $out)) return true;
			usleep(500000);
		}
		return false;
	}

	/** The first error in the output of fail2ban-client */
	private function error($out) {
		foreach($out as $line) {
			if(preg_match('/\bERROR\s+(.*)$/', $line, $match)) return $match[1];
		}
		return end($out);
	}

	private function run($command, &$out) {
		$out = array();
		exec('timeout 60 fail2ban-client '.$command.' 2>&1', $out, $ret);
		if(empty($out)) $out = array('');
		return $ret == 0;
	}

}
