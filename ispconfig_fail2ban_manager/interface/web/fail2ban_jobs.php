<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_jobs.htm');

$servers = $ui->servers();
$date_format = $ui->dateFormat();
$msg = '';
if($ui->input('do') == 'clear' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();
	$ui->deleteJobs(array('ban', 'unban'));
	$msg = $wb['jobs_cleared_txt'];
}

$filter = $ui->filter('jobs', array('search_ip', 'search_action', 'search_server', 'search_jail', 'search_user'));
$search_server = $app->functions->intval($filter['search_server']);

$users = array_column((array)$app->db->queryAllRecords('SELECT userid, username FROM sys_user'), 'username', 'userid');
$jobs = array();
$total = 0;
$user_names = array();
$jail_names = array();
foreach($app->db->queryAllRecords("SELECT sys_userid, server_id, tstamp, action_type, action_param, action_state, response FROM sys_remoteaction WHERE action_type IN ('ispconfig_fail2ban_manager_ban', 'ispconfig_fail2ban_manager_unban') AND (response IS NULL OR response != 'hidden') ORDER BY action_id DESC LIMIT 0,1000") as $job) {
	$param = json_decode($job['action_param'], true);
	if(!is_array($param)) continue;
	$result = 'result_'.$job['response'].'_txt';
	if($job['action_state'] == 'pending') $result = 'result_pending_txt';
	elseif(!isset($wb[$result])) $result = ($job['action_state'] == 'ok') ? 'result_done_txt' : 'result_failed_txt';
	$classes = array('ok' => 'success', 'warning' => 'warning', 'error' => 'danger', 'pending' => 'info');
	$total++;
	$job_user = isset($users[$job['sys_userid']]) ? $users[$job['sys_userid']] : '#'.$job['sys_userid'];
	$job_jail = $param['jail'] == '*' ? $wb['all_jails_txt'] : $ui->jailLabel($param['jail'], $wb);
	$type = substr($job['action_type'], strlen('ispconfig_fail2ban_manager_'));
	$user_names[$job_user] = $job_user;
	$jail_names[$job_jail] = $job_jail;
	if($filter['search_action'] != '' && $filter['search_action'] !== $type) continue;
	if($filter['search_ip'] != '' && !$ui->matches($param['ip'], $filter['search_ip'])) continue;
	if($search_server != 0 && $search_server != $job['server_id']) continue;
	if($filter['search_jail'] != '' && $filter['search_jail'] !== $job_jail) continue;
	if($filter['search_user'] != '' && $filter['search_user'] !== $job_user) continue;
	$jobs[] = array(
		'time' => (int)$job['tstamp'],
		'action' => $wb[$type.'_txt'],
		'ip' => $ui->sortIp($param['ip']),
		'address' => $param['ip'],
		'server' => isset($servers[$job['server_id']]) ? $servers[$job['server_id']]['name'] : '#'.$job['server_id'],
		'jail' => $job_jail,
		'user' => $job_user,
		'class' => $classes[$job['action_state']],
		'running' => $job['action_state'] == 'pending' ? 1 : 0,
		'result' => $wb[$result]
	);
}
$jobs = $ui->page('jobs', 'monitor/fail2ban_jobs.php', array('time', 'action', 'ip', 'server', 'jail', 'user', 'result'), array('time', 'desc'), $jobs);
foreach($jobs as $key => $job) {
	$jobs[$key]['time'] = date($date_format, $job['time']);
	$jobs[$key]['ip'] = $job['address'] === '*' ? $wb['all_addresses_txt'] : $ui->esc($job['address']);
	$jobs[$key]['has_log'] = $job['address'] === '*' ? 0 : 1;
	$jobs[$key]['link_log'] = $ui->logLink($job['address']);
	$jobs[$key]['server'] = $ui->esc($job['server']);
	$jobs[$key]['jail'] = $ui->esc($job['jail']);
	$jobs[$key]['user'] = $ui->esc($job['user']);
}

//* a selected value stays in its list when there are no jobs for it any more
foreach(array('search_user' => &$user_names, 'search_jail' => &$jail_names) as $field => &$names) {
	if($filter[$field] != '') $names[$filter[$field]] = $filter[$field];
	natcasesort($names);
}
unset($names);

$app->tpl->setLoop('jobs', $jobs);
$app->tpl->setVar('can_clear', $total > 0 ? 1 : 0);
$app->tpl->setVar('confirm_clear_jobs', $ui->escJs($wb['confirm_clear_jobs_txt']));
$app->tpl->setVar('empty', $wb[array_filter($filter) ? 'log_none_txt' : 'no_jobs_txt']);
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('search_ip', $ui->esc($filter['search_ip']));
$app->tpl->setVar('search_action', $ui->options(array('' => '', 'ban' => $wb['ban_txt'], 'unban' => $wb['unban_txt']), $filter['search_action']));
$app->tpl->setVar('search_server', $ui->options(array(0 => $wb['all_servers_txt']) + array_map(function($server) { return $server['name']; }, $servers), $search_server));
$app->tpl->setVar('search_jail', $ui->options(array('' => '') + $jail_names, $filter['search_jail']));
$app->tpl->setVar('search_user', $ui->options(array('' => '') + $user_names, $filter['search_user']));
$ui->refresh('monitor/fail2ban_jobs.php');

$ui->show($wb);
