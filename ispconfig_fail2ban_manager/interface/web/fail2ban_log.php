<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_log.htm');

const FAIL2BAN_MAX_LOG_ROWS = 500;
const FAIL2BAN_NO_ANSWER_AFTER = 300;

$servers = $ui->servers();
$error = '';
$log_ip = $ui->input('log_ip');
$log_server = $app->functions->intval($ui->input('log_server'));
//* the jobs of one search share this id
$search = preg_match('/^[0-9a-f]{16}$/D', $ui->input('search')) ? $ui->input('search') : '';

if($ui->input('do') == 'search' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();

	$search = '';
	$ip = $app->fail2ban_net->normalize($log_ip);
	if($ip === false) {
		$error = $wb['error_ip_txt'];
	} else {
		$ui->deleteJobs(array('log'), 86400);
		//* a repeated click shows the search that is still waiting
		$search = $ui->pendingSearch($log_server, $ip);
		$waiting_search = ($search != '');
		if(!$waiting_search) $search = bin2hex(random_bytes(8));
		if(!$waiting_search && $ui->queue('log', $log_server, $ip, '*', $search) == 0) {
			$search = '';
			$error = $wb['error_no_server_txt'];
		}
	}
}

$notices = array();
$waiting = array();
$rows = array();
$result_head = '';
if($search != '') {
	$jobs = $app->db->queryAllRecords("SELECT server_id, tstamp, action_param, action_state, response FROM sys_remoteaction WHERE action_type = 'ispconfig_fail2ban_manager_log' AND action_param LIKE ?", '%"id":"'.$search.'"%');
	if(empty($jobs)) $error = $wb['log_expired_txt'];
	foreach((array)$jobs as $job) {
		$param = json_decode($job['action_param'], true);
		$log_ip = $param['ip'];
		$result_head = sprintf($wb['log_result_txt'], $log_ip);
		$name = isset($servers[$job['server_id']]) ? $servers[$job['server_id']]['name'] : '#'.$job['server_id'];

		if($job['action_state'] == 'pending') {
			if($job['tstamp'] < time() - FAIL2BAN_NO_ANSWER_AFTER) $notices[] = array('notice' => $ui->esc(sprintf($wb['log_no_answer_txt'], $name)));
			else $waiting[] = $name;
			continue;
		}
		$data = json_decode((string)$job['response'], true);
		if(!is_array($data) || !isset($data['lines']) || !is_array($data['lines'])) {
			$notices[] = array('notice' => $ui->esc(sprintf($wb[$job['response'] == 'no_logfile' ? 'log_no_logfile_txt' : 'log_failed_txt'], $name)));
			continue;
		}
		if(!empty($data['more'])) $notices[] = array('notice' => $ui->esc(sprintf($wb['log_more_txt'], $name, count($data['lines']))));
		foreach(array_reverse($data['lines']) as $line) {
			//* 2026-01-31 10:00:00,123 fail2ban.actions        [123]: NOTICE  [sshd] Ban 192.0.2.1
			if(preg_match('/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\S*\s+fail2ban\S*\s+\[\d+\]:\s+[A-Z]+\s+(.*)$/', $line, $match)) $rows[] = array($match[1], $name, $match[2]);
			else $rows[] = array('', $name, $line);
		}
	}
	//* newest first, lines of the same second keep their order
	usort($rows, function($a, $b) { return strcmp($b[0], $a[0]); });
	if(count($rows) > FAIL2BAN_MAX_LOG_ROWS) {
		$notices[] = array('notice' => $ui->esc(sprintf($wb['log_limit_txt'], FAIL2BAN_MAX_LOG_ROWS, count($rows))));
		$rows = array_slice($rows, 0, FAIL2BAN_MAX_LOG_ROWS);
	}
}

$records = array();
foreach($rows as $row) $records[] = array('time' => $ui->esc($row[0]), 'server' => $ui->esc($row[1]), 'event' => $ui->esc($row[2]));

$server_names = array(0 => $wb['all_servers_txt']);
foreach($servers as $id => $server) {
	if($server['data'] !== null) $server_names[$id] = $server['name'];
}
$app->tpl->setLoop('notices', $notices);
$app->tpl->setLoop('records', $records);
$app->tpl->setVar('error', $ui->esc($error));
$app->tpl->setVar('waiting', empty($waiting) ? '' : $ui->esc(sprintf($wb['log_waiting_txt'], implode(', ', $waiting))));
$app->tpl->setVar('search', $search);
$app->tpl->setVar('result_head', $ui->esc($result_head != '' ? $result_head : $wb['log_entries_txt']));
//* "nothing found" only once every server has answered
$app->tpl->setVar('empty', $wb[($result_head != '' && empty($waiting)) ? 'log_none_txt' : 'log_none_yet_txt']);
$app->tpl->setVar('log_ip', $ui->esc($log_ip));
$app->tpl->setVar('log_server', $ui->options($server_names, $log_server));

$ui->show($wb);
