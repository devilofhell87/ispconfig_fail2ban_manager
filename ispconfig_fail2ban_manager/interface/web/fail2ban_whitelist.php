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

$msg = $ui->message();
if($ui->input('do') == 'delete' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();
	$app->db->query('DELETE FROM ispconfig_fail2ban_manager_whitelist WHERE whitelist_id = ?', $app->functions->intval($ui->input('whitelist_id')));
	$msg = $wb['whitelist_deleted_txt'];
}

$filter = $ui->filter('whitelist', array('search_ip', 'search_server', 'search_note'));
$search_net = $app->fail2ban_net->normalize($filter['search_ip']);
$search_server = $app->functions->intval($filter['search_server']);

$rows = array();
foreach($app->db->queryAllRecords('SELECT * FROM ispconfig_fail2ban_manager_whitelist ORDER BY server_id') as $row) {
	//* a complete address or network also finds the networks that contain it, anything else is a text search
	if($filter['search_ip'] != '' && strpos($row['ip'], $filter['search_ip']) === false
		&& ($search_net === false || !$app->fail2ban_net->overlaps($search_net, $row['ip']))) continue;
	//* entries for all servers count for each of them
	if($search_server != 0 && $row['server_id'] != 0 && $row['server_id'] != $search_server) continue;
	if($filter['search_note'] != '' && mb_stripos($row['note'], $filter['search_note']) === false) continue;
	$rows[] = array(
		'id' => (int)$row['whitelist_id'],
		'address' => $row['ip'],
		'ip' => $ui->sortIp($row['ip']),
		'server' => isset($server_names[$row['server_id']]) ? $server_names[$row['server_id']] : '#'.$row['server_id'],
		'note' => (string)$row['note'],
		'created' => (int)$row['created'],
		'created_by' => (string)$row['created_by']
	);
}

$records = array();
foreach($ui->page('whitelist', 'monitor/fail2ban_whitelist.php', array('ip', 'server', 'note', 'created', 'created_by'), array('ip', 'asc'), $rows) as $row) {
	$records[] = array(
		'ip' => $ui->esc($row['address']),
		'server' => $ui->esc($row['server']),
		'note' => $ui->esc($row['note']),
		'created' => date('Y-m-d', $row['created']),
		'created_by' => $row['created_by'] != '' ? $ui->esc($row['created_by']) : '-',
		'link' => $ui->escJs('monitor/fail2ban_whitelist.php?do=delete&whitelist_id='.$row['id']),
		'confirm' => $ui->escJs(sprintf($wb['confirm_whitelist_delete_txt'], $row['address']))
	);
}

$app->tpl->setLoop('records', $records);
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('empty', $wb[array_filter($filter) ? 'no_whitelist_found_txt' : 'no_whitelist_txt']);
$app->tpl->setVar('search_ip', $ui->esc($filter['search_ip']));
$app->tpl->setVar('search_note', $ui->esc($filter['search_note']));
$app->tpl->setVar('search_server', $ui->options($server_names, $search_server));

$ui->show($wb);
