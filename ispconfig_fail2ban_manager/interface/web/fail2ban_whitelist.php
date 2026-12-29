<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_whitelist.htm');

$server_names = array(0 => $wb['all_servers_txt']);
foreach($ui->servers() as $id => $server) $server_names[$id] = $server['name'];

$msg = '';
$error = '';
$refused = null;	//* the addresses to show again, null = all
$do = $ui->input('do');
if($do != '' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();

	if($do == 'add') {
		$server_id = $app->functions->intval($ui->input('new_server'));
		$list = $ui->addresses($ui->input('new_ip'), $wb, $error);
		if($error == '' && !isset($server_names[$server_id])) {
			$error = $wb['error_no_server_txt'];
		} elseif($error == '') {
			$done = array();
			$problems = array();
			foreach($list as $ip) {
				$result = $ui->addWhitelist($ip, $server_id, $ui->input('new_note'));
				if($result == 'added') $done[] = $ip;
				else $problems[$result == 'exists' ? 'error_exists_txt' : 'result_failed_txt'][] = $ip;
			}
			if($done) $msg = sprintf($wb['whitelist_added_txt'], implode(', ', $done));
			if($problems) {
				$error = $ui->problemText($problems, $wb, count($list) > 1);
				$refused = implode(', ', array_merge(...array_values($problems)));
			}
		}
	} elseif($do == 'delete') {
		$app->db->query('DELETE FROM ispconfig_fail2ban_manager_whitelist WHERE whitelist_id = ?', $app->functions->intval($ui->input('whitelist_id')));
		$msg = $wb['whitelist_deleted_txt'];
	}
}

$records = array();
foreach($app->db->queryAllRecords('SELECT * FROM ispconfig_fail2ban_manager_whitelist ORDER BY ip, server_id') as $row) {
	$records[] = array(
		'ip' => $ui->esc($row['ip']),
		'server' => $ui->esc(isset($server_names[$row['server_id']]) ? $server_names[$row['server_id']] : '#'.$row['server_id']),
		'note' => $ui->esc($row['note']),
		'created' => $ui->esc(date('Y-m-d', $row['created']).' '.$row['created_by']),
		'link' => $ui->escJs('monitor/fail2ban_whitelist.php?do=delete&whitelist_id='.(int)$row['whitelist_id']),
		'confirm' => $ui->escJs(sprintf($wb['confirm_whitelist_delete_txt'], $row['ip']))
	);
}

$app->tpl->setLoop('records', $records);
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('error', nl2br($ui->esc($error)));
$app->tpl->setVar('new_ip', $error != '' ? $ui->esc($refused !== null ? $refused : $ui->input('new_ip')) : '');
$app->tpl->setVar('new_note', $error != '' ? $ui->esc($ui->input('new_note')) : '');
$app->tpl->setVar('new_server', $ui->options($server_names, $error != '' ? $ui->input('new_server') : 0));

$ui->show($wb);
