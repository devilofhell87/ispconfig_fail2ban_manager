<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_bans.htm');

const FAIL2BAN_STALE_AFTER = 300;

$servers = $ui->servers();
$msg = $ui->message();
$error = '';

//* The buttons of the rows, the forms are in fail2ban_edit.php
$do = $ui->input('do');
if($do != '' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();

	if($do == 'clear_jobs') {
		$ui->deleteJobs(array('ban', 'unban'));
		$msg = $wb['jobs_cleared_txt'];
	} elseif($do == 'unban' || $do == 'unban_selected') {
		//* the bin of a row or all ticked rows, each one is [address, [[server, jail], ...]]
		$selected = $do == 'unban' ? array($ui->input('row')) : $ui->selected($ui->input('table') == 'permanent' ? 'permanent_rows' : 'bans_rows');
		$done = array();
		$on_servers = array();
		$problem = '';
		foreach(count($selected) > $ui::MAX_ADDRESSES ? array() : $selected as $row) {
			$row = json_decode($row, true);
			$ip = $app->fail2ban_net->normalize(isset($row[0]) ? $row[0] : '');
			if($ip === false || !isset($row[1]) || !is_array($row[1])) continue;
			foreach($row[1] as $ban) {
				if(!isset($ban[0], $ban[1]) || !is_int($ban[0]) || !is_string($ban[1]) || !isset($servers[$ban[0]]) || $ban[1] == '' || $ban[1] == '*') continue;
				if($ui->queue('unban', $ban[0], $ip, $ban[1]) > 0) {
					$done[$ip] = true;
					$on_servers[$ban[0]] = true;
				} else {
					$problem = $wb[$ui->problem()];
				}
			}
		}
		if(count($done) == 1) $msg = sprintf($wb['unban_queued_txt'], key($done), count($on_servers));
		elseif($done) $msg = sprintf($wb['unban_selected_queued_txt'], count($done), count($on_servers));
		elseif(count($selected) > $ui::MAX_ADDRESSES) $error = sprintf($wb['error_too_many_txt'], $ui::MAX_ADDRESSES);
		else $error = $problem != '' ? $problem : $wb['error_select_ban_txt'];
	} elseif($do == 'whitelist') {
		foreach($ui->addresses($ui->input('row_ip'), $wb, $error) as $ip) {
			if($ui->addWhitelist($ip, 0, '') == 'failed') {
				$error = $wb['result_failed_txt'];
			} else {
				//* the servers lift the ban with the whitelist anyway, the unban job shows the result
				$ui->queue('unban', 0, $ip, '*');
				$msg = sprintf($wb['whitelist_unban_txt'], $ip);
			}
		}
	}
}

//* Reports of the servers
$filter = $ui->filter('bans', array('search_ip', 'search_server', 'search_jail'));
$search_ip = $filter['search_ip'];
$search_server = $app->functions->intval($filter['search_server']);
$search_jail = $filter['search_jail'];
$permanent_filter = $ui->filter('permanent', array('search_permanent_ip', 'search_permanent_server'));
$permanent_server = $app->functions->intval($permanent_filter['search_permanent_server']);

//* a complete address or network also finds the networks that contain it, anything else is a text search
$matches = function($ip, $search) use ($app) {
	return $search == '' || strpos($ip, $search) !== false
		|| ($app->fail2ban_net->normalize($search) !== false && $app->fail2ban_net->overlaps($search, $ip));
};

$server_names = array();
$jails_by_server = array(0 => array());
$problems = array();
//* another server may not have the jail that was selected before
if($search_server != 0 && $search_jail != '' && isset($servers[$search_server]) && $servers[$search_server]['data'] !== null
	&& !in_array($search_jail, array_column($servers[$search_server]['data']['jails'], 'name'), true)) $search_jail = '';
$rows = array();
$permanent_rows = array();
$permanent_ready = array();
$has_permanent = false;
$total = 0;
$date_format = $app->lng('conf_format_datetime');
if($date_format == 'conf_format_datetime') $date_format = 'Y-m-d H:i';

$outdated = array();
foreach($servers as $id => $server) {
	if($server['data'] === null) {
		$problems[] = array('problem' => $ui->esc(sprintf($wb['status_no_report_txt'], $server['name'])));
		continue;
	}
	$server_names[$id] = $server['name'];
	if(fail2ban_net::updateState($ui->version($server)) == 'required') $outdated[] = $server['name'];
	$jails_by_server[$id] = array();
	if($server['data']['status'] == 'down') {
		$problems[] = array('problem' => $ui->esc(sprintf($wb['status_down_txt'], $server['name'])));
	} elseif($server['data']['status'] == 'not_installed') {
		$problems[] = array('problem' => $ui->esc(sprintf($wb['status_not_installed_txt'], $server['name'])));
	}
	if($server['created'] < time() - FAIL2BAN_STALE_AFTER) {
		$problems[] = array('problem' => $ui->esc(sprintf($wb['status_stale_txt'], $server['name'], date($date_format, $server['created']))));
	}
	foreach($server['data']['jails'] as $jail) {
		if($jail['name'] === fail2ban_net::PERMANENT_JAIL) {
			$permanent_ready[$id] = true;
			$has_permanent = $has_permanent || !empty($jail['bans']);
			foreach($permanent_server == 0 || $permanent_server == $id ? $jail['bans'] : array() as $ban) {
				if($matches($ban[0], $permanent_filter['search_permanent_ip'])) $permanent_rows[] = array($id, $jail['name'], $ban[0], (int)$ban[1], (int)$ban[2]);
			}
		} else {
			$jails_by_server[$id][] = $jail['name'];
			$total += $jail['total'];
		}
		if($jail['name'] !== fail2ban_net::PERMANENT_JAIL && !in_array($jail['name'], $jails_by_server[0], true)) $jails_by_server[0][] = $jail['name'];
		if(!empty($jail['unreadable'])) $problems[] = array('problem' => $ui->esc(sprintf($wb['status_unreadable_txt'], $server['name'], $ui->jailLabel($jail['name'], $wb))));
		if($jail['total'] > count($jail['bans'])) {
			$problems[] = array('problem' => $ui->esc(sprintf($wb['status_truncated_txt'], $server['name'], $ui->jailLabel($jail['name'], $wb), count($jail['bans']), $jail['total'])));
		}
		if($jail['name'] === fail2ban_net::PERMANENT_JAIL) continue;
		if($search_server != 0 && $search_server != $id) continue;
		if($search_jail != '' && $search_jail !== $jail['name']) continue;
		foreach($jail['bans'] as $ban) {
			if($matches($ban[0], $search_ip)) $rows[] = array($id, $jail['name'], $ban[0], (int)$ban[1], (int)$ban[2]);
		}
	}
}
if($outdated) $problems[] = array('problem' => $ui->esc(sprintf($wb['outdated_txt'], implode(', ', $outdated), fail2ban_net::VERSION)));
foreach($jails_by_server as $id => $names) sort($jails_by_server[$id]);
$jail_names = isset($jails_by_server[$search_server]) ? $jails_by_server[$search_server] : array();
//* one row for each address, with all its servers and jails
$group = function($bans) use ($app, $ui, $servers) {
	$rows = array();
	foreach($bans as list($id, $jail, $ip, $start, $end)) {
		$address = $app->fail2ban_net->normalize($ip);
		$key = 'ip '.($address !== false ? $address : $ip);
		if($end < 0) $end = PHP_INT_MAX;
		if(!isset($rows[$key])) $rows[$key] = array('address' => $address, 'text' => $ip, 'ip' => $ui->sortIp($ip), 'bans' => array(), 'servers' => array(), 'jails' => array(), 'start' => $start, 'end' => $end);
		$rows[$key]['bans'][] = array($id, $jail);
		$rows[$key]['servers'][$id] = $servers[$id]['name'];
		$rows[$key]['jails'][$jail] = $jail;
		$rows[$key]['start'] = min($rows[$key]['start'], $start);
		$rows[$key]['end'] = max($rows[$key]['end'], $end);
	}
	foreach($rows as $key => $row) {
		sort($rows[$key]['jails']);
		$rows[$key]['server'] = implode(', ', $row['servers']);
		$rows[$key]['jail'] = implode(', ', $rows[$key]['jails']);
	}
	return array_values($rows);
};
$rows = $group($rows);
$permanent_rows = $group($permanent_rows);
$found = count($rows);
$rows = $ui->page('bans', 'monitor/fail2ban_bans.php', array('ip', 'server', 'jail', 'start', 'end'), array('start', 'desc'), $rows);
$permanent_rows = $ui->page('permanent', 'monitor/fail2ban_bans.php', array('ip', 'server', 'start'), array('start', 'desc'), $permanent_rows);

$whitelist = $app->db->queryAllRecords('SELECT server_id, ip FROM ispconfig_fail2ban_manager_whitelist');
$lists = array('bans' => array(), 'permanent' => array());
foreach(array('bans' => $rows, 'permanent' => $permanent_rows) as $list => $list_rows) {
	foreach($list_rows as $row) {
		$ip = $row['text'];
		$listed = false;
		foreach($whitelist as $entry) $listed = $listed || ($entry['server_id'] == 0 && $entry['ip'] === $row['address']);
		$waiting = true;
		$places = array();
		foreach($row['bans'] as list($id, $jail)) {
			$waiting = $waiting && $ui->pending($id, $row['address'], $jail) == 'unban';
			$places[$servers[$id]['name']][] = $jail;
		}
		//* what the bin will lift, server by server
		foreach($places as $name => $jails) $places[$name] = $list == 'permanent' ? $name : $name.': '.implode(', ', $jails);
		$places = implode("\n", $places);
		$lists[$list][] = array(
			'ip' => $ui->esc($ip),
			'row' => $ui->esc(json_encode(array($ip, $row['bans']), JSON_INVALID_UTF8_SUBSTITUTE)),
			'server' => $ui->several($row['servers'], count($row['servers']) > 1 && count($row['servers']) == count($server_names) ? $wb['all_servers_txt'] : ''),
			'jail' => $ui->several($row['jails']),
			'places' => $ui->esc($places),
			'start' => $row['start'] > 0 ? date($date_format, $row['start']) : '-',
			'end' => $row['end'] == PHP_INT_MAX ? $wb['permanent_txt'] : date($date_format, $row['end']),
			//* fail2ban can also ban user names or sessions, these are only shown
			'can_unban' => $row['address'] !== false ? 1 : 0,
			'waiting' => $waiting ? 1 : 0,
			//* the button Whitelist was pressed, the servers have not lifted the bans yet
			'whitelisting' => $listed && $waiting ? 1 : 0,
			'can_whitelist' => $listed ? 0 : 1,
			'link_whitelist' => $ui->escJs('monitor/fail2ban_bans.php?do=whitelist&row_ip='.rawurlencode($ip)),
			'link_log' => $ui->logLink($ip),
			'confirm_whitelist' => $ui->escJs(sprintf($wb['confirm_whitelist_txt'], $ip)),
			'confirm_unban' => $ui->escJs(sprintf($wb[$list == 'permanent' ? 'confirm_unban_permanent_txt' : 'confirm_unban_txt'], $ip)."\n\n".$places)
		);
	}
}

//* Latest jobs
$jobs = array();
foreach($app->db->queryAllRecords("SELECT server_id, tstamp, action_type, action_param, action_state, response FROM sys_remoteaction WHERE action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND (response IS NULL OR response != 'hidden') ORDER BY action_id DESC LIMIT 0,1000") as $job) {
	$param = json_decode($job['action_param'], true);
	if(!is_array($param)) continue;
	$result = 'result_'.$job['response'].'_txt';
	if($job['action_state'] == 'pending') $result = 'result_pending_txt';
	elseif(!isset($wb[$result])) $result = ($job['action_state'] == 'ok') ? 'result_done_txt' : 'result_failed_txt';
	$classes = array('ok' => 'success', 'warning' => 'warning', 'error' => 'danger', 'pending' => 'info');
	$jobs[] = array(
		'time' => (int)$job['tstamp'],
		'action' => $wb[$job['action_type'] == 'ispconfig_fail2ban_manager_ban' ? 'ban_txt' : 'unban_txt'],
		'ip' => $ui->sortIp($param['ip']),
		'address' => $param['ip'],
		'server' => isset($servers[$job['server_id']]) ? $servers[$job['server_id']]['name'] : '#'.$job['server_id'],
		'jail' => $param['jail'] == '*' ? $wb['all_jails_txt'] : $ui->jailLabel($param['jail'], $wb),
		'class' => $classes[$job['action_state']],
		'running' => $job['action_state'] == 'pending' ? 1 : 0,
		'result' => $wb[$result]
	);
}
$jobs = $ui->page('jobs', 'monitor/fail2ban_bans.php', array('time', 'action', 'ip', 'server', 'jail', 'result'), array('time', 'desc'), $jobs);
foreach($jobs as $key => $job) {
	$jobs[$key]['time'] = date($date_format, $job['time']);
	$jobs[$key]['ip'] = $job['address'] === '*' ? $wb['all_addresses_txt'] : $ui->esc($job['address']);
	$jobs[$key]['has_log'] = $job['address'] === '*' ? 0 : 1;
	$jobs[$key]['link_log'] = $ui->logLink($job['address']);
	$jobs[$key]['server'] = $ui->esc($job['server']);
	$jobs[$key]['jail'] = $ui->esc($job['jail']);
}

$all_servers = array(0 => $wb['all_servers_txt']) + $server_names;
$app->tpl->setLoop('problems', $problems);
$app->tpl->setLoop('records', $lists['bans']);
$app->tpl->setLoop('jobs', $jobs);
$app->tpl->setVar('confirm_unban_selected', $ui->esc($wb['confirm_unban_selected_txt']));
$app->tpl->setVar('max_selected', $ui::MAX_ADDRESSES);
$app->tpl->setVar('too_many', $ui->esc(sprintf($wb['error_too_many_txt'], $ui::MAX_ADDRESSES)));
$app->tpl->setVar('confirm_clear_jobs', $ui->escJs($wb['confirm_clear_jobs_txt']));
$app->tpl->setLoop('permanent', $lists['permanent']);
//* the buttons for all bans are off while their job waits on every server
$all_waiting = !empty($server_names);
foreach($server_names as $id => $name) $all_waiting = $all_waiting && $ui->pending($id, '*', '*') == 'unban';
$permanent_waiting = true;
foreach(array_keys($permanent_ready) as $id) $permanent_waiting = $permanent_waiting && $ui->pending($id, '*', fail2ban_net::PERMANENT_JAIL) == 'unban';
$app->tpl->setVar('all_waiting', $all_waiting ? 1 : 0);
//* the buttons show the turning cog while one of their jobs waits
foreach($ui->running() as $button => $running) $app->tpl->setVar($button.'_running', $running ? 1 : 0);
//* a server that has not answered for a while is not worth reloading for
$fresh = $app->db->queryOneRecord("SELECT COUNT(*) AS number FROM sys_remoteaction WHERE action_state = 'pending' AND action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND tstamp > UNIX_TIMESTAMP() - ?", FAIL2BAN_STALE_AFTER);
$app->tpl->setVar('refresh', $fresh['number'] > 0 ? bin2hex(random_bytes(4)) : '');
$app->tpl->setVar('can_unban_permanent', $has_permanent && !$permanent_waiting ? 1 : 0);
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('error', nl2br($ui->esc($error)));
$app->tpl->setVar('summary', $ui->esc(sprintf($wb['summary_txt'], $found, $total)));
$app->tpl->setVar('search_ip', $ui->esc($search_ip));
$app->tpl->setVar('search_permanent_ip', $ui->esc($permanent_filter['search_permanent_ip']));
$app->tpl->setVar('search_permanent_server', $ui->options($all_servers, $permanent_server));
$app->tpl->setVar('search_server', $ui->options($all_servers, $search_server));
$app->tpl->setVar('search_jail', $ui->options(array('' => $wb['all_jails_txt']) + (empty($jail_names) ? array() : array_combine($jail_names, $jail_names)), $search_jail));

$ui->show($wb);
