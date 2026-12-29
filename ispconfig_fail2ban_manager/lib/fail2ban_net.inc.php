<?php

/*
 * Shared by the panel and the server part: version and IP address helpers.
 */
class fail2ban_net {

	//* same as in the file version, build.sh compares them
	const VERSION = '1.10.1';

	//* older servers do not work completely with this panel and have to be updated
	const SERVER_VERSION = '1.8.0';

	//* the first version that can update itself from the panel
	const UPDATE_VERSION = '1.9.0';

	//* the jail for bans from the panel, created by install/permanent_jail.inc.php
	const PERMANENT_JAIL = 'permanent-ban';

	/**
	 * Canonical form of an address or network: "192.0.2.1", "192.0.2.0/24", "2001:db8::/32".
	 * Host bits are cleared, /32 (IPv4) and /128 (IPv6) are dropped.
	 * @param string $input
	 * @param int $min_v4 shortest accepted IPv4 prefix
	 * @param int $min_v6 shortest accepted IPv6 prefix
	 * @return string|false
	 */
	public function normalize($input, $min_v4 = 8, $min_v6 = 16) {
		if(!is_string($input)) return false;
		$parts = explode('/', trim($input));
		if(count($parts) > 2 || filter_var($parts[0], FILTER_VALIDATE_IP) === false) return false;

		$bin = inet_pton($parts[0]);
		//* ::ffff:192.0.2.1 is the IPv4 address
		if(strlen($bin) == 16 && substr($bin, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
			if(isset($parts[1])) return false;
			$bin = substr($bin, 12);
		}
		$max = strlen($bin) * 8;
		$prefix = $max;
		if(isset($parts[1])) {
			if(!preg_match('/^[0-9]{1,3}$/D', $parts[1]) || (int)$parts[1] > $max) return false;
			$prefix = (int)$parts[1];
		}
		if($prefix < ($max == 32 ? $min_v4 : $min_v6)) return false;

		return inet_ntop($bin & $this->mask($prefix, $max)).($prefix < $max ? '/'.$prefix : '');
	}

	/**
	 * What to do with a server: 'current', 'available' (an update is possible), 'required' or 'newer'
	 * (than $latest). $version = '' is a server from before 1.8.0, it does not report its version.
	 */
	public static function updateState($version, $latest = self::VERSION) {
		if($version == '' || version_compare($version, self::SERVER_VERSION, '<')) return 'required';
		$compared = version_compare($version, $latest);
		return $compared == 0 ? 'current' : ($compared < 0 ? 'available' : 'newer');
	}

	/**
	 * Do two addresses or networks share an address?
	 */
	public function overlaps($a, $b) {
		$a = $this->split($a);
		$b = $this->split($b);
		if($a === false || $b === false || strlen($a[0]) != strlen($b[0])) return false;

		$mask = $this->mask(min($a[1], $b[1]), strlen($a[0]) * 8);
		return ($a[0] & $mask) === ($b[0] & $mask);
	}

	/**
	 * The bans of $bans whose address is part of an entry of $list. Both are lists of array(address, ...).
	 */
	public function covered($bans, $list) {
		$single = array();
		$networks = array();
		foreach($list as $entry) {
			$net = $this->normalize($entry[0], 0, 0);
			if($net === false) continue;
			$single[$net] = true;
			if(strpos($net, '/') !== false) $networks[] = $this->split($net);
		}
		$found = array();
		foreach($single ? $bans : array() as $ban) {
			$ip = $this->normalize($ban[0], 0, 0);
			if($ip === false) continue;
			$covered = isset($single[$ip]);
			$parts = $covered || !$networks ? null : $this->split($ip);
			foreach($parts ? $networks : array() as $net) {
				if(strlen($net[0]) != strlen($parts[0]) || $net[1] > $parts[1]) continue;
				$mask = $this->mask($net[1], strlen($net[0]) * 8);
				if(($net[0] & $mask) === ($parts[0] & $mask)) $covered = true;
			}
			if($covered) $found[] = $ban;
		}
		return $found;
	}

	/**
	 * First entry of $list that shares an address with $ip, false if there is none
	 */
	public function findOverlap($ip, $list) {
		foreach($list as $entry) {
			if($this->overlaps($ip, $entry)) return $entry;
		}
		return false;
	}

	private function split($net) {
		$net = $this->normalize($net, 0, 0);
		if($net === false) return false;
		$parts = explode('/', $net);
		$bin = inet_pton($parts[0]);
		return array($bin, isset($parts[1]) ? (int)$parts[1] : strlen($bin) * 8);
	}

	private function mask($prefix, $bits) {
		$mask = str_repeat("\xff", intdiv($prefix, 8));
		if($prefix % 8) $mask .= chr((0xff << (8 - $prefix % 8)) & 0xff);
		return str_pad($mask, intdiv($bits, 8), "\0");
	}

}
