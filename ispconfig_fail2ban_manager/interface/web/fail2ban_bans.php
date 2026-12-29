<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_bans.htm');

const FAIL2BAN_MAX_ROWS = 200;
const FAIL2BAN_STALE_AFTER = 300;

$servers = $ui->servers();
$msg = '';
$error = '';
$refused = null;	//* the addresses to show again, null = all

//* Jobs: ban and unban
$do = $ui->input('do');
if($do != '' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();

	$prefix = ($do == 'ban') ? 'ban_' : (($do == 'unban_ip') ? 'unban_' : 'row_');
	$server_id = $app->functions->intval($ui->input($prefix.'server'));
	$jail = ($do == 'unban_ip') ? '*' : (($do == 'ban') ? fail2ban_net::PERMANENT_JAIL : $ui->input('row_jail'));

	if($do == 'unban_all') {
		$selected = $ui->inputList('unban_all_servers');
		$count = 0;
		foreach(in_array(0, $selected, true) ? array(0) : array_unique($selected) as $id) $count += $ui->queue('unban', $id, '*', '*');
		if($count > 0) $msg = sprintf($wb['unban_all_queued_txt'], $count);
		else $error = $wb[empty($selected) ? 'error_select_server_txt' : $ui->problem()];
	} elseif($do == 'clear_jobs') {
		$ui->deleteJobs(array('ban', 'unban'));
		$msg = $wb['jobs_cleared_txt'];
	} elseif($do == 'unban_permanent') {
		$id = $app->functions->intval($ui->input('permanent_server'));
		$count = $ui->queue('unban', $id, '*', fail2ban_net::PERMANENT_JAIL);
		if($count > 0) $msg = sprintf($wb['unban_permanent_queued_txt'], $count);
		else $error = $wb[$ui->problem()];
	} elseif($server_id != 0 && !isset($servers[$server_id])) {
		$error = $wb['error_no_server_txt'];
	} elseif(in_array($do, array('ban', 'unban', 'unban_ip', 'whitelist'), true) && ($do == 'whitelist' || $jail != '')) {
		$list = ($do == 'ban') ? $ui->addresses($ui->input('ban_ip'), $wb, $error, 16, 32) : $ui->addresses($ui->input($prefix.'ip'), $wb, $error);
		$count = 0;
		$done = array();
		$problems = array();
		foreach($list as $ip) {
			$problem = ($do == 'ban') ? $ui->banProblem($ip, $server_id) : '';
			if($problem == '' && $do == 'whitelist') {
				//* the servers lift the ban with the whitelist anyway, the unban job shows the result
				if($ui->addWhitelist($ip, 0, '') == 'failed') $problem = 'result_failed_txt';
				else $ui->queue('unban', 0, $ip, '*');
			} elseif($problem == '') {
				$jobs = $ui->queue($do == 'ban' ? 'ban' : 'unban', $server_id, $ip, $jail);
				$count = max($count, $jobs);
				if($jobs == 0) $problem = $ui->problem();
			}
			if($problem == '') $done[] = $ip;
			else $problems[$problem][] = $ip;
		}
		if($done && $do == 'whitelist') $msg = sprintf($wb['whitelist_unban_txt'], implode(', ', $done));
		elseif($done) $msg = sprintf($wb[$do == 'ban' ? 'ban_queued_txt' : 'unban_queued_txt'], implode(', ', $done), $count);
		if($problems) {
			$error = $ui->problemText($problems, $wb, count($list) > 1);
			$refused = implode(', ', array_merge(...array_values($problems)));
		}
	}
}

//* Reports of the servers
$search_ip = $ui->input('search_ip');
$search_net = $app->fail2ban_net->normalize($search_ip);
$search_server = $app->functions->intval($ui->input('search_server'));
$search_jail = $ui->input('search_jail');

$server_names = array();
$jails_by_server = array(0 => array());
$problems = array();
//* another server may not have the jail that was selected before
if($search_server != 0 && $search_jail != '' && isset($servers[$search_server]) && $servers[$search_server]['data'] !== null
	&& !in_array($search_jail, array_column($servers[$search_server]['data']['jails'], 'name'), true)) $search_jail = '';
$rows = array();
$permanent_rows = array();
$permanent_ready = array();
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
			foreach($jail['bans'] as $ban) $permanent_rows[] = array($id, $jail['name'], $ban[0], (int)$ban[1], (int)$ban[2]);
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
			//* a complete address or network also finds the networks that contain it, anything else is a text search
			if($search_ip != '' && strpos($ban[0], $search_ip) === false
				&& ($search_net === false || !$app->fail2ban_net->overlaps($search_net, $ban[0]))) continue;
			$rows[] = array($id, $jail['name'], $ban[0], (int)$ban[1], (int)$ban[2]);
		}
	}
}
if($outdated) $problems[] = array('problem' => $ui->esc(sprintf($wb['outdated_txt'], implode(', ', $outdated), fail2ban_net::VERSION)));
foreach($jails_by_server as $id => $names) sort($jails_by_server[$id]);
$jail_names = isset($jails_by_server[$search_server]) ? $jails_by_server[$search_server] : array();
usort($rows, function($a, $b) { return $b[3] <=> $a[3]; });
$found = count($rows);
usort($permanent_rows, function($a, $b) { return $b[3] <=> $a[3]; });

$whitelist = $app->db->queryAllRecords('SELECT server_id, ip FROM ispconfig_fail2ban_manager_whitelist');
$records = array();
$permanent = array();
foreach(array_merge(array_slice($rows, 0, FAIL2BAN_MAX_ROWS), array_slice($permanent_rows, 0, FAIL2BAN_MAX_ROWS)) as $row) {
	list($id, $jail, $ip, $start, $end) = $row;
	$address = $app->fail2ban_net->normalize($ip);
	$listed = false;
	foreach($whitelist as $entry) $listed = $listed || ($entry['server_id'] == 0 && $entry['ip'] === $address);
	$link = 'monitor/fail2ban_bans.php?do=unban&row_ip='.rawurlencode($ip);
	$is_permanent = ($jail === fail2ban_net::PERMANENT_JAIL);
	$record = array(
		'ip' => $ui->esc($ip),
		'server' => $ui->esc($servers[$id]['name']),
		'jail' => $ui->esc($jail),
		'start' => $start > 0 ? date($date_format, $start) : '-',
		'end' => $end < 0 ? $wb['permanent_txt'] : date($date_format, $end),
		//* fail2ban can also ban user names or sessions, these are only shown
		'can_unban' => $address !== false ? 1 : 0,
		'waiting' => $ui->pending($id, $address, $jail) == 'unban' ? 1 : 0,
		'can_whitelist' => $listed ? 0 : 1,
		'link_jail' => $ui->escJs($link.'&row_server='.$id.'&row_jail='.rawurlencode($jail)),
		'link_whitelist' => $ui->escJs('monitor/fail2ban_bans.php?do=whitelist&row_ip='.rawurlencode($ip)),
		'link_log' => $ui->logLink($ip),
		'confirm_whitelist' => $ui->escJs(sprintf($wb['confirm_whitelist_txt'], $ip)),
		'confirm_jail' => $ui->escJs($is_permanent ? sprintf($wb['confirm_unban_permanent_txt'], $ip, $servers[$id]['name']) : sprintf($wb['confirm_unban_txt'], $ip, $jail, $servers[$id]['name']))
	);
	if($is_permanent) $permanent[] = $record;
	else $records[] = $record;
}

//* Latest jobs
$jobs = array();
foreach($app->db->queryAllRecords("SELECT server_id, tstamp, action_type, action_param, action_state, response FROM sys_remoteaction WHERE action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND (response IS NULL OR response != 'hidden') ORDER BY action_id DESC LIMIT 0,30") as $job) {
	$param = json_decode($job['action_param'], true);
	if(!is_array($param)) continue;
	$result = 'result_'.$job['response'].'_txt';
	if($job['action_state'] == 'pending') $result = 'result_pending_txt';
	elseif(!isset($wb[$result])) $result = ($job['action_state'] == 'ok') ? 'result_done_txt' : 'result_failed_txt';
	$classes = array('ok' => 'success', 'warning' => 'warning', 'error' => 'danger', 'pending' => 'info');
	$jobs[] = array(
		'time' => date($date_format, $job['tstamp']),
		'action' => $wb[$job['action_type'] == 'ispconfig_fail2ban_manager_ban' ? 'ban_txt' : 'unban_txt'],
		'ip' => $param['ip'] === '*' ? $wb['all_addresses_txt'] : $ui->esc($param['ip']),
		'has_log' => $param['ip'] === '*' ? 0 : 1,
		'server' => $ui->esc(isset($servers[$job['server_id']]) ? $servers[$job['server_id']]['name'] : '#'.$job['server_id']),
		'jail' => $param['jail'] == '*' ? $wb['all_jails_txt'] : $ui->esc($ui->jailLabel($param['jail'], $wb)),
		'link_log' => $ui->logLink($param['ip']),
		'class' => $classes[$job['action_state']],
		'result' => $wb[$result]
	);
}

$all_servers = array(0 => $wb['all_servers_txt']) + $server_names;
$app->tpl->setLoop('problems', $problems);
$app->tpl->setLoop('records', $records);
$app->tpl->setLoop('jobs', $jobs);
$app->tpl->setVar('confirm_clear_jobs', $ui->escJs($wb['confirm_clear_jobs_txt']));
$app->tpl->setLoop('permanent', $permanent);
//* the buttons for all bans are off while their job waits on every server
$all_waiting = !empty($server_names);
foreach($server_names as $id => $name) $all_waiting = $all_waiting && $ui->pending($id, '*', '*') == 'unban';
$permanent_waiting = true;
foreach(array_keys($permanent_ready) as $id) $permanent_waiting = $permanent_waiting && $ui->pending($id, '*', fail2ban_net::PERMANENT_JAIL) == 'unban';
$app->tpl->setVar('all_waiting', $all_waiting ? 1 : 0);
$app->tpl->setVar('permanent_waiting', $permanent_waiting ? 1 : 0);
//* a server that has not answered for a while is not worth reloading for
$fresh = $app->db->queryOneRecord("SELECT COUNT(*) AS number FROM sys_remoteaction WHERE action_state = 'pending' AND action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND tstamp > UNIX_TIMESTAMP() - ?", FAIL2BAN_STALE_AFTER);
$app->tpl->setVar('refresh', $fresh['number'] > 0 ? bin2hex(random_bytes(4)) : '');
$app->tpl->setVar('permanent_summary', $ui->esc(sprintf($wb['permanent_summary_txt'], count($permanent), count($permanent_rows))));
$app->tpl->setVar('permanent_server', $ui->options($all_servers, 0));
$app->tpl->setVar('confirm_unban_all_permanent', $ui->escJs($wb['confirm_unban_all_permanent_txt']));
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('error', nl2br($ui->esc($error)));
$app->tpl->setVar('summary', $ui->esc(sprintf($wb['summary_txt'], count($records), $found, $total)));
$app->tpl->setVar('search_ip', $ui->esc($search_ip));
$app->tpl->setVar('search_server', $ui->options($all_servers, $search_server));
$app->tpl->setVar('search_jail', $ui->options(array('' => $wb['all_jails_txt']) + (empty($jail_names) ? array() : array_combine($jail_names, $jail_names)), $search_jail));
//* keep the input of a rejected ban
$app->tpl->setVar('ban_ip', $error != '' ? $ui->esc($refused !== null && $do == 'ban' ? $refused : $ui->input('ban_ip')) : '');
$app->tpl->setVar('ban_server', $ui->options($all_servers, $error != '' ? $ui->input('ban_server') : 0));
$app->tpl->setVar('confirm_ban', $ui->escJs($wb['confirm_ban_txt']));
//* servers that can not take permanent bans yet
$no_jail = array();
foreach($server_names as $id => $name) {
	if($servers[$id]['data']['status'] == 'ok' && empty($permanent_ready[$id])) $no_jail[] = $name;
}
$app->tpl->setVar('no_jail', empty($no_jail) ? '' : $ui->esc(sprintf($wb['no_permanent_jail_txt'], implode(', ', $no_jail))));
$unban_all_servers = array();
foreach($server_names as $id => $name) $unban_all_servers[] = array('id' => $id, 'name' => $ui->esc($name));
$app->tpl->setLoop('unban_all_servers', $unban_all_servers);
$app->tpl->setVar('confirm_unban_all', $ui->escJs($wb['confirm_unban_all_txt']));
$app->tpl->setVar('unban_ip', $error != '' ? $ui->esc($refused !== null && $do == 'unban_ip' ? $refused : $ui->input('unban_ip')) : '');
$app->tpl->setVar('unban_server', $ui->options($all_servers, 0));

$ui->show($wb);
