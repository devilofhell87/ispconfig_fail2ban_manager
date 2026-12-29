<?php

/*
 * Shared functions of the fail2ban pages of the panel.
 */
class ispconfig_fail2ban_manager_ui {

	//* for one submit
	const MAX_ADDRESSES = 100;
	//* seconds without a report or an answer
	const STALE_AFTER = 300;

	private $servers = null;
	private $infrastructure = null;
	private $pending = null;
	private $problem = '';
	private $limits = array();
	private $limit_changed = false;

	/** Access check and language file, returns the texts */
	public function init() {
		global $app;

		$app->auth->check_module_permissions('monitor');
		if(!$app->auth->is_admin()) die('Allowed for administrators only.');
		return $this->texts();
	}

	public function texts() {
		global $app;

		$wb = array();
		$dir = ISPC_WEB_PATH.'/monitor/lib/lang/';
		include $dir.'en_ispconfig_fail2ban_manager.lng';
		$language = $app->functions->check_language($_SESSION['s']['language']);
		//* a translation may be incomplete, the English texts fill the gaps
		if($language != 'en' && is_file($dir.$language.'_ispconfig_fail2ban_manager.lng')) include $dir.$language.'_ispconfig_fail2ban_manager.lng';
		return $wb;
	}

	/** Version of the extension on a server with a report, '' before 1.8.0 */
	public function version($server) {
		return (isset($server['data']['version']) && is_string($server['data']['version'])) ? $server['data']['version'] : '';
	}

	/** Servers with their latest report: id => array(name, created, data), data is null without a report */
	public function servers() {
		global $app;

		if($this->servers !== null) return $this->servers;
		$this->servers = array();
		foreach($app->db->queryAllRecords('SELECT server_id, server_name FROM server WHERE active = 1 ORDER BY server_name') as $server) {
			$report = $app->db->queryOneRecord('SELECT created, data FROM monitor_data WHERE type = ? AND server_id = ? ORDER BY created DESC', 'ispconfig_fail2ban_manager', $server['server_id']);
			$data = is_array($report) ? json_decode($report['data'], true) : null;
			$this->servers[(int)$server['server_id']] = array(
				'name' => $server['server_name'],
				'created' => is_array($report) ? (int)$report['created'] : 0,
				'data' => (is_array($data) && isset($data['jails']) && is_array($data['jails'])) ? $data : null
			);
		}
		return $this->servers;
	}

	/**
	 * Queue a job for one server, $server_id = 0 for all servers that report to this extension.
	 * Servers where the job would change nothing are left out, see problem().
	 * $extra = more parameters for the server. Returns the number of jobs.
	 */
	public function queue($type, $server_id, $ip, $jail, $job_id = '', $extra = array()) {
		global $app;

		if($job_id == '') $job_id = bin2hex(random_bytes(8));
		$this->problem = 'error_no_server_txt';
		$count = 0;
		foreach($this->servers() as $id => $server) {
			if($server['data'] === null || ($server_id != 0 && $server_id != $id)) continue;
			if($type == 'ban' && !in_array($jail, array_column($server['data']['jails'], 'name'), true)) {
				if($this->problem == 'error_no_server_txt') $this->problem = 'error_jail_server_txt';
				continue;
			}
			if($type != 'log') {
				$pending = $this->pending($id, $ip, $jail);
				if($pending == $type) {
					$this->problem = 'error_pending_txt';
					continue;
				}
				if($type == 'ban' && $pending == '' && $this->isBanned($server, $ip, $jail)) {
					if($this->problem != 'error_pending_txt') $this->problem = 'error_already_banned_txt';
					continue;
				}
			}
			$param = json_encode(array('ip' => $ip, 'jail' => $jail, 'id' => $job_id) + $extra);
			if($app->db->query('INSERT INTO sys_remoteaction (sys_userid, server_id, tstamp, action_type, action_param, action_state, response) VALUES (?, ?, UNIX_TIMESTAMP(), ?, ?, ?, ?)', $app->auth->get_user_id(), $id, 'ispconfig_fail2ban_manager_'.$type, $param, 'pending', '')) {
				$count++;
				if($type != 'log') $this->rememberBan($type, $id, $ip, $jail);
			}
		}
		$this->pending = null;
		return $count;
	}

	/** Who requested a permanent ban. The jobs can not tell, their list can be cleared. */
	private function rememberBan($type, $server_id, $ip, $jail) {
		global $app;

		if($type == 'ban') {
			if($jail === fail2ban_net::PERMANENT_JAIL) $app->db->query('REPLACE INTO ispconfig_fail2ban_manager_ban (server_id, ip, created_by) VALUES (?, ?, ?)', $server_id, $ip, $_SESSION['s']['user']['username']);
		} elseif($ip !== '*') {
			if($jail === '*' || $jail === fail2ban_net::PERMANENT_JAIL) $app->db->query('DELETE FROM ispconfig_fail2ban_manager_ban WHERE server_id = ? AND ip = ?', $server_id, $ip);
		} elseif($jail === fail2ban_net::PERMANENT_JAIL) {
			$app->db->query('DELETE FROM ispconfig_fail2ban_manager_ban WHERE server_id = ?', $server_id);
		}
	}

	/** Queue the update of one server to the latest release */
	public function queueUpdate($server_id) {
		global $app;

		//* old results are of no use
		$this->deleteJobs(array('update'), 30 * 86400);
		$param = json_encode(array('id' => bin2hex(random_bytes(8))));
		return $app->db->query('INSERT INTO sys_remoteaction (sys_userid, server_id, tstamp, action_type, action_param, action_state, response) VALUES (?, ?, UNIX_TIMESTAMP(), ?, ?, ?, ?)', $app->auth->get_user_id(), $server_id, 'ispconfig_fail2ban_manager_update', $param, 'pending', '');
	}

	/** The last update job of every server: id => array(state, response, tstamp, running) */
	public function updates() {
		global $app;

		$updates = array();
		foreach($app->db->queryAllRecords("SELECT server_id, action_state, response, tstamp FROM sys_remoteaction WHERE action_type = 'ispconfig_fail2ban_manager_update' ORDER BY action_id") as $job) {
			$id = (int)$job['server_id'];
			$servers = $this->servers();
			//* a finished update shows with the next report of the server
			$running = $job['action_state'] == 'pending'
				|| ($job['action_state'] == 'ok' && isset($servers[$id]) && $servers[$id]['created'] <= $job['tstamp']);
			$updates[$id] = array('state' => $job['action_state'], 'response' => $job['response'], 'tstamp' => (int)$job['tstamp'], 'running' => $running);
		}
		return $updates;
	}

	/** Text key: why the last queue() call created no job */
	public function problem() {
		return $this->problem;
	}

	/**
	 * What the waiting jobs of a server will do with an address in a jail: 'ban', 'unban' or ''.
	 * The last job counts. $jail = '*' asks for all jails, $ip = '*' for all addresses.
	 */
	public function pending($server_id, $ip, $jail) {
		global $app;

		if($this->pending === null) {
			$this->pending = array();
			foreach($app->db->queryAllRecords("SELECT server_id, action_type, action_param FROM sys_remoteaction WHERE action_state = 'pending' AND action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') ORDER BY action_id") as $job) {
				$param = json_decode($job['action_param'], true);
				if(is_array($param)) $this->pending[(int)$job['server_id']][] = array($job['action_type'] == 'ispconfig_fail2ban_manager_ban' ? 'ban' : 'unban', $param['ip'], $param['jail']);
			}
		}
		$state = '';
		foreach(isset($this->pending[$server_id]) ? $this->pending[$server_id] : array() as $job) {
			if($job[0] == 'unban') {
				if($job[1] !== '*') $covered = $job[1] === $ip && ($job[2] === '*' || $job[2] === $jail);
				//* unbanning all addresses leaves the permanent bans alone, these have a job of their own
				elseif($job[2] === '*') $covered = $jail === '*' ? $ip === '*' : $jail !== fail2ban_net::PERMANENT_JAIL;
				else $covered = $job[2] === $jail;
				if($covered) $state = 'unban';
			} elseif(($ip === '*' || $job[1] === $ip) && ($job[2] === $jail || ($jail === '*' && ($ip !== '*' || $job[2] !== fail2ban_net::PERMANENT_JAIL)))) {
				$state = 'ban';
			}
		}
		return $state;
	}

	/** The buttons of the page with the bans that have waiting jobs: name => true or false */
	public function running() {
		$running = array('ban' => false, 'unban_all' => false, 'unban_all_permanent' => false);
		//* fills the list of the waiting jobs
		$this->pending(0, '*', '*');
		foreach($this->pending as $jobs) {
			foreach($jobs as $job) {
				$permanent = $job[2] === fail2ban_net::PERMANENT_JAIL;
				if($job[0] == 'ban') $running['ban'] = true;
				elseif($job[1] === '*') $running[$permanent ? 'unban_all_permanent' : 'unban_all'] = true;
			}
		}
		return $running;
	}

	private function isBanned($server, $ip, $jail) {
		global $app;

		foreach($server['data']['jails'] as $entry) {
			if($entry['name'] !== $jail) continue;
			foreach($entry['bans'] as $ban) {
				if(($ban[2] < 0 || $ban[2] > time()) && $app->fail2ban_net->normalize($ban[0]) === $ip) return true;
			}
		}
		return false;
	}

	/** Id of a waiting log search for the same address, servers and period, '' if there is none */
	public function pendingSearch($server_id, $ip, $period) {
		global $app;

		$searches = array();
		foreach($app->db->queryAllRecords("SELECT server_id, action_param FROM sys_remoteaction WHERE action_type = 'ispconfig_fail2ban_manager_log' AND action_state = 'pending'") as $job) {
			$param = json_decode($job['action_param'], true);
			if(is_array($param) && $param['ip'] === $ip && array_intersect_key($param, array('from' => 1, 'to' => 1)) == $period) $searches[$param['id']][] = (int)$job['server_id'];
		}
		$wanted = array();
		foreach($this->servers() as $id => $server) {
			if($server['data'] !== null && ($server_id == 0 || $server_id == $id)) $wanted[] = $id;
		}
		foreach($searches as $id => $found) {
			if(!empty($wanted) && !array_diff($wanted, $found)) return $id;
		}
		return '';
	}

	/**
	 * Delete finished jobs of this extension, $types without the prefix. Waiting jobs stay.
	 * The newest entry of the table has to stay as well: when it is gone, a restart of the database server
	 * can assign its id again, and the servers skip ids they have already seen. It is only hidden.
	 */
	public function deleteJobs($types, $min_age = 0) {
		global $app;

		$newest = $app->db->queryOneRecord('SELECT MAX(action_id) AS id FROM sys_remoteaction');
		foreach($types as $type) {
			$app->db->query("DELETE FROM sys_remoteaction WHERE action_type = ? AND action_state != 'pending' AND tstamp <= UNIX_TIMESTAMP() - ? AND action_id < ?", 'ispconfig_fail2ban_manager_'.$type, $min_age, $newest['id']);
			$app->db->query("UPDATE sys_remoteaction SET response = 'hidden' WHERE action_type = ? AND action_state != 'pending' AND tstamp <= UNIX_TIMESTAMP() - ? AND action_id = ?", 'ispconfig_fail2ban_manager_'.$type, $min_age, $newest['id']);
		}
	}

	/** Name of a jail for the panel, the jail of the permanent bans is an internal detail */
	public function jailLabel($jail, $wb) {
		return $jail === fail2ban_net::PERMANENT_JAIL ? $wb['permanent_ban_txt'] : $jail;
	}

	/** Link to the log of an address, for submitForm() */
	public function logLink($ip) {
		return $this->escJs('monitor/fail2ban_log.php?do=search&log_server=0&log_ip='.rawurlencode($ip));
	}

	/**
	 * The addresses of an input, separated by commas or white space: list of normalized addresses.
	 * Nothing is accepted when one of them is wrong: $error gets the text and the list is empty.
	 */
	public function addresses($input, $wb, &$error, $min_v4 = 8, $min_v6 = 16) {
		global $app;

		$app->uses('fail2ban_net');
		$error = '';
		$parts = preg_split('/[\s,]+/', $input, -1, PREG_SPLIT_NO_EMPTY);
		if(count($parts) > self::MAX_ADDRESSES) $error = sprintf($wb['error_too_many_txt'], self::MAX_ADDRESSES);
		elseif(!$parts) $error = $wb['error_ip_txt'];
		$list = array();
		$problems = array();
		foreach($error == '' ? $parts : array() as $part) {
			$ip = $app->fail2ban_net->normalize($part);
			if($ip === false) $problems['error_ip_txt'][] = $part;
			elseif($app->fail2ban_net->normalize($part, $min_v4, $min_v6) === false) $problems['error_network_txt'][] = $part;
			else $list[$ip] = $ip;
		}
		if($problems) $error = $this->problemText($problems, $wb, count($parts) > 1);
		return $error == '' ? array_values($list) : array();
	}

	/** Text for refused addresses, $problems = text key => list of addresses. One line for each reason. */
	public function problemText($problems, $wb, $show_addresses) {
		$lines = array();
		foreach($problems as $key => $list) $lines[] = ($show_addresses ? implode(', ', $list).': ' : '').$wb[$key];
		return implode("\n", $lines);
	}

	/** Add a normalized address to the whitelist, $server_id = 0 for all servers. Returns 'added', 'exists' or 'failed'. */
	public function addWhitelist($ip, $server_id, $note) {
		global $app;

		if(is_array($app->db->queryOneRecord('SELECT whitelist_id FROM ispconfig_fail2ban_manager_whitelist WHERE ip = ? AND server_id = ?', $ip, $server_id))) return 'exists';
		return $app->db->query('INSERT INTO ispconfig_fail2ban_manager_whitelist (server_id, ip, note, created_by, created) VALUES (?, ?, ?, ?, UNIX_TIMESTAMP())', $server_id, $ip, mb_substr($note, 0, 255), $_SESSION['s']['user']['username']) ? 'added' : 'failed';
	}

	/** True when all servers have answered a log search with all lines of a period */
	public function hasPeriod($search, $period) {
		global $app;

		$jobs = $app->db->queryAllRecords("SELECT action_param, action_state, response FROM sys_remoteaction WHERE action_type = 'ispconfig_fail2ban_manager_log' AND action_param LIKE ?", '%"id":"'.$search.'"%');
		foreach((array)$jobs as $job) {
			$data = json_decode((string)$job['response'], true);
			if($job['action_state'] == 'pending' || !is_array($data) || !isset($data['lines']) || !empty($data['more'])) return false;
			$param = json_decode($job['action_param'], true) + array('from' => '', 'to' => '');
			if($param['from'] != '' && ($period['from'] == '' || $period['from'] < $param['from'])) return false;
			if($param['to'] != '' && ($period['to'] == '' || $period['to'] > $param['to'])) return false;
		}
		return !empty($jobs);
	}

	/** Why an address may not be banned: a text key, empty if it may */
	public function banProblem($ip, $server_id) {
		global $app;

		$app->uses('fail2ban_net');
		if($app->fail2ban_net->overlaps($ip, $_SERVER['REMOTE_ADDR'])) return 'error_own_client_txt';

		//* once for all addresses of a submit, the names have to be resolved
		if($this->infrastructure === null) {
			$this->infrastructure = array('127.0.0.0/8', '::1');
			foreach($app->db->queryAllRecords('SELECT ip_address FROM server_ip') as $row) $this->infrastructure[] = $row['ip_address'];
			foreach($this->servers() as $server) {
				foreach((array)@gethostbynamel($server['name']) as $address) $this->infrastructure[] = $address;
			}
		}
		if($app->fail2ban_net->findOverlap($ip, array_filter($this->infrastructure)) !== false) return 'error_server_address_txt';

		$whitelist = $app->db->queryAllRecords('SELECT ip FROM ispconfig_fail2ban_manager_whitelist WHERE server_id = 0 OR server_id = ? OR ? = 0', $server_id, $server_id);
		if($app->fail2ban_net->findOverlap($ip, array_column($whitelist, 'ip')) !== false) return 'error_whitelisted_txt';
		return '';
	}

	/** One request variable as string, arrays are ignored */
	public function input($name) {
		return (isset($_REQUEST[$name]) && is_string($_REQUEST[$name])) ? trim($_REQUEST[$name]) : '';
	}

	/** The values of a group of checkboxes as list of integers */
	public function inputList($name) {
		return (isset($_REQUEST[$name]) && is_array($_REQUEST[$name])) ? array_map('intval', array_filter($_REQUEST[$name], 'is_string')) : array();
	}

	/** Show a list with a message after a form was saved */
	public function redirect($list, $msg) {
		$_SESSION['fail2ban_msg'] = $msg;
		die('HEADER_REDIRECT:'.$list);
	}

	/** The message of redirect(), only once */
	public function message() {
		$msg = isset($_SESSION['fail2ban_msg']) ? $_SESSION['fail2ban_msg'] : '';
		unset($_SESSION['fail2ban_msg']);
		return $msg;
	}

	/**
	 * Rows per page. The main list of a page shares the setting of all lists of the panel, the permanent
	 * bans below another list have one of their own.
	 */
	private function limit($list) {
		global $app;

		if(isset($this->limits[$list])) return $this->limits[$list];
		$own = $list == 'permanent';
		if($own) $old = isset($_SESSION['fail2ban_limit'][$list]) ? $_SESSION['fail2ban_limit'][$list] : 15;
		else $old = !empty($_SESSION['search']['limit']) ? (int)$_SESSION['search']['limit'] : 15;
		$new = (int)$this->input($own ? 'search_limit_'.$list : 'search_limit');
		$limit = $new > 0 ? $new : $old;
		if($limit != $old) {
			$this->limit_changed = true;
			if($own) {
				$_SESSION['fail2ban_limit'][$list] = $limit;
				unset($_SESSION['fail2ban_page'][$list]);
			} else {
				$_SESSION['search']['limit'] = $limit;
				unset($_SESSION['fail2ban_page']);
			}
		}
		$name = $own ? 'search_limit_'.$list : 'search_limit';
		$options = array(5 => '5', 15 => '15', 25 => '25', 50 => '50', 100 => '100', 999999999 => 'all');
		$app->tpl->setVar('limit_'.$list, '<select name="'.$name.'" class="search_limit" style="width: 60px;">'.$this->options($options, $limit).'</select>');
		return $this->limits[$list] = $limit;
	}

	/** True when the list was only sorted or got another number of rows */
	public function isView($list) {
		$this->limit($list);
		return $this->limit_changed || $this->input('orderby') != '';
	}

	/** The search fields above a list, the session keeps them like in the other lists of the panel */
	public function filter($list, $fields) {
		$values = isset($_SESSION['fail2ban_filter'][$list]) ? $_SESSION['fail2ban_filter'][$list] : array_fill_keys($fields, '');
		if($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST[$fields[0]])) {
			$new = array();
			foreach($fields as $field) $new[$field] = $this->input($field);
			if($new !== $values) unset($_SESSION['fail2ban_page'][$list]);
			$values = $_SESSION['fail2ban_filter'][$list] = $new;
		}
		return $values;
	}

	/**
	 * One page of a list, sorted by the column that was clicked. $rows = list of arrays with one value to sort by
	 * for each of the $columns, $sort = column and direction until one is clicked.
	 * Sets paging_<list>, limit_<list> and the attributes of the column heads, head_<list>_<column>.
	 */
	public function page($list, $file, $columns, $sort, $rows, $params = '') {
		global $app;

		$limit = $this->limit($list);
		if(isset($_SESSION['fail2ban_sort'][$list])) $sort = $_SESSION['fail2ban_sort'][$list];
		$clicked = strpos($this->input('orderby'), $list.'_') === 0 ? substr($this->input('orderby'), strlen($list) + 1) : '';
		if(in_array($clicked, $columns, true)) {
			$sort = $_SESSION['fail2ban_sort'][$list] = array($clicked, $sort == array($clicked, 'asc') ? 'desc' : 'asc');
		}
		list($by, $direction) = $sort;

		//* equal rows keep their order
		$keys = array_keys($rows);
		usort($keys, function($a, $b) use ($rows, $by, $direction) {
			//* rows with 'first' stay on top
			$first = (int)!empty($rows[$b]['first']) <=> (int)!empty($rows[$a]['first']);
			if($first != 0) return $first;
			$x = $rows[$a][$by];
			$y = $rows[$b][$by];
			$order = is_int($x) && is_int($y) ? $x <=> $y : strcasecmp($x, $y);
			if($direction == 'desc') $order = -$order;
			return $order != 0 ? $order : $a <=> $b;
		});

		if($this->input('list') === $list) $_SESSION['fail2ban_page'][$list] = (int)$this->input('page');
		$last = max(0, (int)ceil(count($rows) / $limit) - 1);
		$page = isset($_SESSION['fail2ban_page'][$list]) ? max(0, min($last, $_SESSION['fail2ban_page'][$list])) : 0;

		$app->uses('listform');
		$app->tpl->setVar('paging_'.$list, $app->listform->getPagingHTML(array(
			'list_file' => $file, 'page_params' => '&list='.$list.$params, 'page' => $page, 'pages' => $last,
			'show_page_back' => $page > 0 ? 1 : 0, 'last_page' => $page - 1,
			'show_page_next' => $page < $last ? 1 : 0, 'next_page' => $page + 1)));
		foreach($columns as $column) {
			$app->tpl->setVar('head_'.$list.'_'.$column, 'data-column="'.$list.'_'.$column.'"'.($column == $by ? ' data-ordered="'.$direction.'"' : ''));
		}

		$result = array();
		foreach(array_slice($keys, $page * $limit, $limit) as $key) $result[] = $rows[$key];
		return $result;
	}

	/** Search for an address: a complete address or network also finds the networks that contain it, anything else is a text search */
	public function matches($ip, $search) {
		global $app;

		return $search == '' || strpos($ip, $search) !== false
			|| ($app->fail2ban_net->normalize($search) !== false && $app->fail2ban_net->normalize($ip) !== false && $app->fail2ban_net->overlaps($search, $ip));
	}

	public function dateFormat() {
		global $app;

		$format = $app->lng('conf_format_datetime');
		return $format == 'conf_format_datetime' ? 'Y-m-d H:i' : $format;
	}

	/** Reload a page while bans or unbans are waiting, unless something is being entered or the page was left. Sets refresh. */
	public function refresh($file) {
		global $app;

		//* a server that has not answered for a while is not worth reloading for
		$fresh = $app->db->queryOneRecord("SELECT COUNT(*) AS number FROM sys_remoteaction WHERE action_state = 'pending' AND action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND tstamp > UNIX_TIMESTAMP() - ?", self::STALE_AFTER);
		$script = <<<'SCRIPT'
<span id="{ID}"></span>
<script type="text/javascript">
(function() {
	var refresh = function() {
		if(!$('#{ID}').length) return;
		var used = $('#pageContent').find('input:focus, select:focus, .select2-dropdown-open').length;
		if(!used && !window.fail2banSending) fail2banSubmit('{FILE}');
		else setTimeout(refresh, 10000);
	};
	setTimeout(refresh, 10000);
})();
</script>
SCRIPT;
		$app->tpl->setVar('refresh', $fresh['number'] > 0 ? strtr($script, array('{ID}' => 'fail2ban_refresh_'.bin2hex(random_bytes(4)), '{FILE}' => $file)) : '');
	}

	/** Value to sort addresses by: IPv4, IPv6, then everything else */
	public function sortIp($ip) {
		$parts = explode('/', $ip);
		$binary = @inet_pton($parts[0]);
		return $binary === false ? 'z'.$ip : sprintf('%02d', strlen($binary)).'-'.bin2hex($binary).'/'.sprintf('%03d', isset($parts[1]) ? $parts[1] : 999);
	}

	/** Names below each other for a cell of a list, a long list is shortened. $all = text to show instead. */
	public function several($names, $all = '') {
		if($all != '') return $this->esc($all);
		$names = array_values($names);
		$more = count($names) > 3 ? count($names) - 2 : 0;
		if($more > 0) $names = array_slice($names, 0, 2);
		return implode('<br />', array_map(array($this, 'esc'), $names)).($more > 0 ? '<br />+'.$more : '');
	}

	/** Options of a select, $options = array(value => label) */
	public function options($options, $selected) {
		$html = '';
		foreach($options as $value => $label) {
			$html .= '<option value="'.$this->esc($value).'"'.((string)$value === (string)$selected ? ' selected="selected"' : '').'>'.$this->esc($label).'</option>';
		}
		return $html;
	}

	public function esc($text) {
		return htmlspecialchars((string)$text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	}

	/** Text or list as JavaScript value inside an HTML attribute */
	public function escJs($text) {
		return $this->esc(json_encode(is_array($text) ? (object)$text : (string)$text, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE));
	}

	/** Script of all pages: checks the address fields and submits */
	private function script($wb) {
		$texts = json_encode(array('ip' => $wb['error_ip_txt'], 'network' => $wb['error_network_txt'], 'many' => sprintf($wb['error_too_many_txt'], self::MAX_ADDRESSES)), JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE);
		$script = <<<'SCRIPT'
<script type="text/javascript">
(function() {
	var texts = {TEXTS}, max = {MAX};

	//* Same rules as fail2ban_net::normalize(), which has the last word. Returns the name of the error.
	function problem(value, min_v4, min_v6) {
		var parts = value.trim().split('/'), v4 = /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(?!$)|$)){4}$/.test(parts[0]);
		if(!v4) {
			if(!/^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(parts[0])) return 'ip';
			try { new URL('http://[' + parts[0] + ']/'); } catch(e) { return 'ip'; }
		}
		if(parts.length == 1) return '';
		var prefix = parseInt(parts[1], 10);
		if(parts.length > 2 || !/^[0-9]{1,3}$/.test(parts[1]) || prefix > (v4 ? 32 : 128) || prefix < (v4 ? 8 : 16)) return 'ip';
		return prefix < (v4 ? min_v4 : min_v6) ? 'network' : '';
	}

	//* Fields with data-multiple take several addresses, separated by commas or white space
	function message(field) {
		var min_v4 = field.data('min-v4') || 8, min_v6 = field.data('min-v6') || 16;
		var list = field.data('multiple') ? field.val().split(/[\s,]+/).filter(function(value) { return value != ''; }) : [field.val()];
		if(!list.length) return texts.ip;
		if(list.length > max) return texts.many;
		var wrong = { ip: [], network: [] };
		list.forEach(function(value) {
			var error = problem(value, min_v4, min_v6);
			if(error) wrong[error].push(value);
		});
		return ['ip', 'network'].filter(function(error) { return wrong[error].length; }).map(function(error) {
			return (list.length > 1 ? wrong[error].join(', ') + ': ' : '') + texts[error];
		}).join(' ');
	}

	function check(field) {
		var text = message(field), cell = field.parent();
		cell.toggleClass('has-error', text != '').find('.text-danger').remove();
		field.attr('aria-invalid', text != '');
		if(text) $('<span class="text-danger"></span>').text(text).appendTo(cell);
		return text == '';
	}

	//* a text field drops the line breaks of a pasted list and would join the addresses
	$('input.fail2ban-ip[data-multiple]').on('paste', function(event) {
		var data = event.originalEvent.clipboardData, text = data ? data.getData('text') : '';
		if(!/[\r\n]/.test(text.trim())) return;
		event.preventDefault();
		var start = this.selectionStart, list = text.trim().split(/[\s,]+/).join(', ');
		this.value = this.value.substring(0, start) + list + this.value.substring(this.selectionEnd);
		this.setSelectionRange(start + list.length, start + list.length);
		$(this).trigger('input');
	});

	//* wait a moment after leaving a field: the message moves the page, a click on a button would miss it
	$('input.fail2ban-ip').on('blur', function() {
		var field = $(this);
		setTimeout(function() { if(field.val().trim() != '' && !field.is(':focus')) check(field); }, 300);
	}).on('input', function() {
		var field = $(this);
		if(!field.parent().hasClass('has-error')) return;
		if(field.val().trim() != '') check(field);
		else field.removeAttr('aria-invalid').parent().removeClass('has-error').find('.text-danger').remove();
	});

	//* The pressed button shows the turning cog, in place of its icon or before its text. Returns a function to undo it.
	var showCog = function(button) {
		if(!button.length) return $.noop;
		var html = button.html(), cog = '<i class="fa fa-cog fa-spin" aria-hidden="true"></i>', icon = button.find('.icon, .bi, .fa').first();
		if(icon.length) icon.replaceWith(cog);
		else button.prepend(cog + ' ');
		return function() { button.html(html); };
	};

	//* Submit once: all buttons of the page are off until the answer is there. field = name of the address field to check.
	window.fail2banSending = false;
	window.fail2banSubmit = function(target, confirmation, field) {
		if(window.fail2banSending) return;
		if(field) {
			field = $('input[name=' + field + ']');
			if(!check(field)) {
				field.focus();
				return;
			}
		}
		if(confirmation && !window.confirm(confirmation)) return;
		window.fail2banSending = true;
		var buttons = $('#pageContent button').not(':disabled');
		//* the enter key in a field counts as the button of the form, without an event the page reloads itself
		var pressed = window.event && window.event.target ? $(window.event.target).closest('#pageContent button') : $();
		if(!pressed.length && window.event && window.event.type == 'keypress') pressed = $('#fail2ban_save');
		var reset = showCog(pressed);
		$(document).off('ajaxError.fail2ban').on('ajaxError.fail2ban', function(event, xhr, settings) {
			if(settings.url != target) return;
			window.fail2banSending = false;
			buttons.prop('disabled', false);
			reset();
		});
		ISPConfig.submitForm('pageForm', target);
		buttons.prop('disabled', true);
	};
})();
</script>
SCRIPT;
		return strtr($script, array('{TEXTS}' => $texts, '{MAX}' => self::MAX_ADDRESSES));
	}

	public function show($wb) {
		global $app;

		$app->tpl->setVar('fail2ban_script', $this->script($wb));
		$token = $app->auth->csrf_token_get('ispconfig_fail2ban_manager');
		$app->tpl->setVar('_csrf_id', $token['csrf_id']);
		$app->tpl->setVar('_csrf_key', $token['csrf_key']);
		$app->tpl->setVar($wb);
		$app->tpl_defaults();
		$app->tpl->pparse();
	}

}
