<?php

/*
 * Talks to the local fail2ban through fail2ban-client.
 * Results of ban() and unban() are array(state, code), the panel translates the code.
 */
class ispconfig_fail2ban_manager {

	const TYPE = 'ispconfig_fail2ban_manager';
	const MAX_BANS_PER_JAIL = 10000;
	const MAX_LOG_LINES = 300;

	private $net;
	private $jails = null;

	public function __construct() {
		$this->net = new fail2ban_net();
	}

	/** Unban an address in one jail, or in all jails with $jail = '*'. $ip = '*' lifts all bans:
	 * with $jail = '*' all except the permanent ones, with the permanent jail only these. */
	public function unban($ip, $jail) {
		$all = ($ip === '*' && ($jail === '*' || $jail === fail2ban_net::PERMANENT_JAIL));
		if(!$all) $ip = $this->net->normalize($ip);
		if($ip === false) return array('error', 'invalid_ip');

		if($all) return $this->unbanAll($jail !== '*');
		if($jail === '*') {
			$out = $this->client('unban ?', $ip);
		} else {
			$jails = $this->getJails();
			if($jails === false) return array('error', 'fail2ban_down');
			if(!in_array($jail, $jails, true)) return array('warning', 'no_such_jail');
			$out = $this->client('set ? unbanip ?', $jail, $ip);
		}
		if($out === false) return array('error', 'fail2ban_failed');

		//* fail2ban answers with the number of removed bans
		return (int)end($out) > 0 ? array('ok', 'unbanned') : array('warning', 'not_banned');
	}

	private function unbanAll($permanent) {
		$jails = $this->getJails();
		if($jails === false) return array('error', 'fail2ban_down');
		if($permanent && !in_array(fail2ban_net::PERMANENT_JAIL, $jails, true)) return array('warning', 'no_such_jail');

		$count = 0;
		$failed = false;
		foreach($jails as $jail) {
			if(($jail === fail2ban_net::PERMANENT_JAIL) !== $permanent) continue;
			$bans = $this->getBans($jail);
			if($bans === false) {
				$failed = true;
				continue;
			}
			foreach(array_chunk(array_column($bans, 0), 200) as $ids) {
				$out = call_user_func_array(array($this, 'client'), array_merge(array('set ? unbanip'.str_repeat(' ?', count($ids)), $jail), $ids));
				if($out === false) $failed = true;
				else $count += (int)end($out);
			}
		}
		if($failed) return array('error', 'fail2ban_failed');
		return $count > 0 ? array('ok', 'unbanned') : array('warning', 'not_banned');
	}

	public function ban($ip, $jail) {
		global $app;

		$ip = $this->net->normalize($ip, 16, 32);
		if($ip === false) return array('error', 'invalid_ip');
		if($this->net->findOverlap($ip, $this->ownAddresses()) !== false) return array('error', 'own_address');
		$whitelist = $this->getWhitelist();
		if($whitelist === false) return array('error', 'whitelist_unreadable');
		if($this->net->findOverlap($ip, $whitelist) !== false) return array('error', 'whitelisted');

		$jails = $this->getJails();
		if($jails === false) return array('error', 'fail2ban_down');
		if(!in_array($jail, $jails, true)) return array('warning', 'no_such_jail');

		//* A permanent ban replaces the bans in the other jails. These go first: some ban actions, ufw for example,
		//* have one rule for all jails, lifting a ban afterwards would remove the rule of the permanent one.
		$lifted = array();
		if($jail === fail2ban_net::PERMANENT_JAIL) {
			foreach($this->jailsOf($ip) as $other) {
				if($other !== $jail && $this->client('set ? unbanip ?', $other, $ip) !== false) $lifted[] = $other;
			}
		}
		$out = $this->client('set ? banip ?', $jail, $ip);
		if($out === false) {
			foreach($lifted as $other) $this->client('set ? banip ?', $other, $ip);
			return array('error', 'fail2ban_failed');
		}
		return (int)end($out) > 0 ? array('ok', 'banned') : array('warning', 'already_banned');
	}

	/** The jails where an address is banned */
	private function jailsOf($ip) {
		//* [['sshd', 'recidive']]
		$out = $this->client('banned ?', $ip);
		return $out !== false && preg_match_all("/'([^']+)'/", (string)end($out), $match) ? $match[1] : array();
	}

	/**
	 * Lift the bans of addresses that are also banned permanently, $bans = jail => bans. Returns the bans that are left.
	 * Finds what ban() can not: older bans, addresses inside a banned network and bans of the same moment.
	 */
	private function liftDuplicates($bans) {
		global $app;

		if(empty($bans[fail2ban_net::PERMANENT_JAIL])) return $bans;
		foreach($bans as $jail => $list) {
			if($jail === fail2ban_net::PERMANENT_JAIL || !$list) continue;
			foreach(array_chunk(array_column($this->net->covered($list, $bans[fail2ban_net::PERMANENT_JAIL]), 0), 200) as $ids) {
				if(call_user_func_array(array($this, 'client'), array_merge(array('set ? unbanip'.str_repeat(' ?', count($ids)), $jail), $ids)) === false) continue;
				$bans[$jail] = array_values(array_filter($bans[$jail], function($ban) use ($ids) { return !in_array($ban[0], $ids, true); }));
				$app->log('ispconfig_fail2ban_manager: lifted '.count($ids).' ban(s) in jail '.$jail.', the addresses are banned permanently', LOGLEVEL_DEBUG);
			}
		}
		return $bans;
	}

	/**
	 * Bring the ignore lists of the running jails in line with the whitelist of the panel and lift
	 * bans of whitelisted addresses. Only entries this extension added are ever removed, the
	 * ignoreip settings of the fail2ban configuration stay untouched.
	 */
	public function syncWhitelist() {
		$whitelist = $this->getWhitelist();
		//* An unreadable list is not an empty list: keep what is active
		if($whitelist === false) return false;
		return $this->applyWhitelist($whitelist);
	}

	public function removeWhitelist() {
		return $this->applyWhitelist(array());
	}

	private function applyWhitelist($whitelist) {
		global $app;

		$added = $this->loadState();
		if(empty($whitelist) && empty($added)) return true;
		$jails = $this->getJails();
		if($jails === false) return false;

		$new_state = array();
		foreach($jails as $jail) {
			$active = $this->getIgnored($jail);
			if($active === false) {
				if(isset($added[$jail])) $new_state[$jail] = $added[$jail];
				continue;
			}
			$ours = isset($added[$jail]) ? array_intersect($added[$jail], $active) : array();
			foreach(array_diff($ours, $whitelist) as $ip) {
				if($this->client('set ? delignoreip ?', $jail, $ip) !== false) $ours = array_diff($ours, array($ip));
			}
			foreach(array_diff($whitelist, $active) as $ip) {
				if($this->client('set ? addignoreip ?', $jail, $ip) !== false) $ours[] = $ip;
			}
			if(!empty($ours)) $new_state[$jail] = array_values($ours);

			if(empty($whitelist)) continue;
			$bans = $this->getBans($jail);
			if($bans === false) continue;
			foreach($bans as $ban) {
				if($this->net->findOverlap($ban[0], $whitelist) === false) continue;
				$this->client('set ? unbanip ?', $jail, $ban[0]);
				$app->log('ispconfig_fail2ban_manager: lifted the ban of the whitelisted address '.$ban[0].' in jail '.$jail, LOGLEVEL_DEBUG);
			}
		}
		$this->saveState($new_state);
		return true;
	}

	/**
	 * Newest lines about an address in the fail2ban log, including the rotated files.
	 * Returns array(state, code), on success the code is JSON: {"lines":[...],"more":true|false}
	 */
	public function searchLog($ip, $from = '', $to = '') {
		$ip = $this->net->normalize($ip);
		if($ip === false) return array('error', 'invalid_ip');
		foreach(array($from, $to) as $time) {
			if($time !== '' && (!is_string($time) || !preg_match('/^\d{4}-\d\d-\d\d \d\d:\d\d$/D', $time))) return array('error', 'invalid_job');
		}

		$files = $this->logFiles();
		if(empty($files)) return array('warning', 'no_logfile');

		//* the whole address only: 192.0.2.1 must not find 192.0.2.10 or 192.0.2.1/24
		$pattern = '(^|[^0-9a-f.:])'.str_replace('.', '\\.', $ip).'([^0-9a-f.:/]|[.:]([^0-9a-f]|$)|$)';
		$lines = array();
		foreach($files as $file) {
			//* one more than needed shows whether there are older lines
			$found = $this->grepLog($pattern, $file, self::MAX_LOG_LINES + 1 - count($lines), $from, $to);
			if($found === false) return array('error', 'log_failed');
			$lines = array_merge($found, $lines);
			if(count($lines) > self::MAX_LOG_LINES) break;
		}
		$more = count($lines) > self::MAX_LOG_LINES;
		if($more) $lines = array_slice($lines, -self::MAX_LOG_LINES);
		foreach($lines as $key => $line) $lines[$key] = substr($line, 0, 1000);
		return array('ok', json_encode(array('lines' => $lines, 'more' => $more), JSON_INVALID_UTF8_SUBSTITUTE));
	}

	/** The log of fail2ban and its rotated files, newest first */
	private function logFiles() {
		//* without an answer from fail2ban: the default of all distributions
		$log = '/var/log/fail2ban.log';
		$out = $this->client('get logtarget');
		if($out !== false) {
			$log = preg_replace('/^`- /', '', (string)end($out));
			if(substr($log, 0, 1) != '/') return array();
		}
		$files = array();
		foreach((array)glob($log.'*') as $file) {
			//* fail2ban.log, fail2ban.log.1, fail2ban.log.2.gz, fail2ban.log-20260131.gz
			if(is_file($file) && preg_match('/^([.-]\d+)?(\.gz)?$/D', substr($file, strlen($log)))) $files[$file] = filemtime($file);
		}
		arsort($files);
		return array_keys($files);
	}

	private function grepLog($pattern, $file, $max, $from, $to) {
		global $app;

		//* the lines start with the local time of the server: 2026-01-31 10:00:00,123
		$from = ($from === '' ? '0000-00-00 00:00' : $from);
		$to = ($to === '' ? '9999-99-99 99:99' : $to);
		//* grep ends with 1 when nothing was found
		$app->system->exec_safe_pipefail('timeout 60 zgrep -aiE -e ? ? | LC_ALL=C awk -v from=? -v to=? \'{ time = substr($0, 1, 16) "" } time >= from "" && time <= to ""\' | tail -n ?; test ${PIPESTATUS[0]} -le 1', $pattern, $file, $from, $to, $max);
		if($app->system->last_exec_retcode() != 0) return false;
		return $app->system->last_exec_out();
	}

	/** The master database is the local one, same test as in the core */
	private function isMaster() {
		global $conf;

		return empty($conf['dbmaster_host']) || ($conf['dbmaster_host'] == $conf['db_host']
			&& $conf['dbmaster_database'] == $conf['db_database'] && $conf['dbmaster_port'] == $conf['db_port']);
	}

	/** Store the current bans of this server in monitor_data on the master */
	public function report() {
		global $app, $conf;

		$data = array('version' => fail2ban_net::VERSION, 'status' => 'ok', 'jails' => array());
		if($this->isMaster()) {
			$app->uses('ispconfig_fail2ban_manager_updater');
			$data['master'] = true;
			$data['latest'] = $app->ispconfig_fail2ban_manager_updater->latestCached();
		}
		if(!$app->system->is_installed('fail2ban-client')) {
			$data['status'] = 'not_installed';
		} else {
			$jails = $this->getJails();
			if($jails === false) {
				$data['status'] = 'down';
			} else {
				$all = array();
				foreach($jails as $jail) $all[$jail] = $this->getBans($jail);
				foreach($this->liftDuplicates($all) as $jail => $bans) {
					$jail = (string)$jail;
					//* the jail stays selectable in the panel, which also shows the problem
					if($bans === false) {
						$data['jails'][] = array('name' => $jail, 'total' => 0, 'bans' => array(), 'unreadable' => true);
						$app->log('ispconfig_fail2ban_manager: unable to read the bans of jail '.$jail, LOGLEVEL_WARN);
						continue;
					}
					$total = count($bans);
					if($total > self::MAX_BANS_PER_JAIL) {
						//* keep the newest bans
						usort($bans, function($a, $b) { return $b[1] <=> $a[1]; });
						$bans = array_slice($bans, 0, self::MAX_BANS_PER_JAIL);
					}
					$data['jails'][] = array('name' => $jail, 'total' => $total, 'bans' => $bans);
				}
			}
		}

		$json = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
		$now = $app->dbmaster->queryOneRecord('SELECT UNIX_TIMESTAMP() AS now');
		if(!is_array($now)) return false;
		if(!$app->dbmaster->query('REPLACE INTO monitor_data (server_id, type, created, data, state) VALUES (?, ?, ?, ?, ?)', $conf['server_id'], self::TYPE, $now['now'], $json, 'no_state')) return false;
		$app->dbmaster->query('DELETE FROM monitor_data WHERE server_id = ? AND type = ? AND created != ?', $conf['server_id'], self::TYPE, $now['now']);
		return true;
	}

	/** Names of the running jails, false when fail2ban does not answer */
	private function getJails() {
		if($this->jails !== null) return $this->jails;
		$out = $this->client('status');
		if($out === false) return false;
		foreach($out as $line) {
			if(preg_match('/Jail list:\s*(.*)$/', $line, $match)) {
				$this->jails = preg_split('/[\s,]+/', $match[1], -1, PREG_SPLIT_NO_EMPTY);
				return $this->jails;
			}
		}
		return false;
	}

	private function getIgnored($jail) {
		$out = $this->client('get ? ignoreip', $jail);
		if($out === false) return false;
		$list = array();
		foreach($out as $line) {
			if(!preg_match('/^[|`]- (.+)$/', $line, $match)) continue;
			$ip = $this->net->normalize($match[1], 0, 0);
			$list[] = $ip !== false ? $ip : $match[1];
		}
		return $list;
	}

	/** Bans of a jail as list of array(id, start, end), times are unix timestamps, end -1 = permanent */
	private function getBans($jail) {
		$out = $this->client('get ? banip --with-time', $jail);
		if($out === false) return false;

		$bans = array();
		$zone = $this->timezone();
		foreach($out as $line) {
			//* 192.0.2.1 	2026-01-31 10:00:00 + 600 = 2026-01-31 10:10:00
			if(!preg_match('/^(.+?)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+ (-?\d+)(?:\.\d+)? = /', $line, $match)) continue;
			$start = DateTime::createFromFormat('Y-m-d H:i:s', $match[2], $zone);
			$start = $start ? $start->getTimestamp() : 0;
			$bans[] = array($match[1], $start, (int)$match[3] < 0 ? -1 : $start + (int)$match[3]);
		}
		return $bans;
	}

	//* fail2ban prints the time of the system, PHP may be configured for another zone
	private function timezone() {
		$candidates = array((string)getenv('TZ'), preg_replace('~^.*/zoneinfo/~', '', (string)@readlink('/etc/localtime')), trim((string)@file_get_contents('/etc/timezone')), trim((string)exec('date +%:z')));
		foreach($candidates as $name) {
			if($name === '') continue;
			try {
				return new DateTimeZone($name);
			} catch(Exception $e) {
				continue;
			}
		}
		return new DateTimeZone('UTC');
	}

	/** Whitelist entries for this server, false when they can not be read */
	private function getWhitelist() {
		global $app, $conf;

		$result = $app->dbmaster->query('SELECT ip FROM ispconfig_fail2ban_manager_whitelist WHERE server_id = 0 OR server_id = ?', $conf['server_id']);
		if(!$result) {
			$app->log('ispconfig_fail2ban_manager: unable to read the whitelist from the master database', LOGLEVEL_WARN);
			return false;
		}
		$list = array();
		while($row = $result->get()) {
			$ip = $this->net->normalize($row['ip']);
			if($ip !== false) $list[] = $ip;
		}
		$result->free();
		return array_values(array_unique($list));
	}

	/** Addresses that may never be banned here: this server and the master */
	private function ownAddresses() {
		global $conf;

		$list = array('127.0.0.0/8', '::1');
		exec('ip -o addr show 2>/dev/null', $out);
		foreach($out as $line) {
			if(preg_match('/\sinet6?\s+([0-9a-f.:]+)/i', $line, $match)) $list[] = $match[1];
		}
		if(!empty($conf['dbmaster_host'])) {
			$host = $conf['dbmaster_host'];
			if($this->net->normalize($host) !== false) {
				$list[] = $host;
			} else {
				foreach((array)@dns_get_record($host, DNS_A | DNS_AAAA) as $record) {
					if(isset($record['ip'])) $list[] = $record['ip'];
					if(isset($record['ipv6'])) $list[] = $record['ipv6'];
				}
				//* also covers /etc/hosts
				foreach((array)@gethostbynamel($host) as $address) $list[] = $address;
			}
		}
		return array_filter($list);
	}

	/** Run fail2ban-client, returns the output lines or false on failure */
	private function client($command) {
		global $app;

		$args = func_get_args();
		$args[0] = 'timeout 30 fail2ban-client '.$command.' 2>&1';
		call_user_func_array(array($app->system, 'exec_safe'), $args);
		if($app->system->last_exec_retcode() != 0) return false;
		return $app->system->last_exec_out();
	}

	private function stateFile() {
		return '/usr/local/ispconfig/server/temp/ispconfig_fail2ban_manager_whitelist.json';
	}

	private function loadState() {
		$state = json_decode((string)@file_get_contents($this->stateFile()), true);
		return is_array($state) ? $state : array();
	}

	private function saveState($state) {
		$file = $this->stateFile();
		if(empty($state)) {
			if(is_file($file)) unlink($file);
			return;
		}
		file_put_contents($file, json_encode($state));
		chmod($file, 0600);
	}

}
