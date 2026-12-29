<?php

/*
 * The forms behind the buttons above the lists: ban, unban and add to the whitelist.
 */
require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_edit.htm');

//* title, description, button, question, fields and the list it belongs to
$forms = array(
	'ban' => array('ban_head_txt', 'ban_desc_txt', 'ban_txt', 'confirm_ban_txt', array('ip', 'server'), 'bans'),
	'unban' => array('unban_ip_head_txt', 'unban_ip_desc_txt', 'unban_txt', '', array('ip', 'server'), 'bans'),
	'unban_all' => array('unban_all_txt', 'unban_all_desc_txt', 'unban_all_txt', 'confirm_unban_all_txt', array('servers'), 'bans'),
	'unban_permanent' => array('unban_permanent_txt', 'unban_permanent_desc_txt', 'unban_permanent_txt', 'confirm_unban_all_permanent_txt', array('servers'), 'bans'),
	'whitelist' => array('whitelist_add_txt', 'whitelist_desc_txt', 'add_txt', '', array('ip', 'server', 'note'), 'whitelist')
);
$form = $ui->input('form');
if(!isset($forms[$form])) $form = 'ban';
list($title, $description, $button, $question, $fields, $list) = $forms[$form];

//* jobs only go to servers that report, the whitelist waits for the others
$server_names = array();
$no_jail = array();
foreach($ui->servers() as $id => $server) {
	if($server['data'] === null && $form != 'whitelist') continue;
	$server_names[$id] = $server['name'];
	if($form == 'ban' && $server['data']['status'] == 'ok' && !in_array(fail2ban_net::PERMANENT_JAIL, array_column($server['data']['jails'], 'name'), true)) $no_jail[] = $server['name'];
}

$msg = '';
$error = '';
$ip_value = $ui->input('ip');
$server_id = $app->functions->intval($ui->input('server'));
$selected = $ui->inputList('servers');

if($ui->input('do') == 'save' && $_SERVER['REQUEST_METHOD'] == 'POST') {
	$app->auth->csrf_token_check();

	if(in_array('servers', $fields, true)) {
		$count = 0;
		foreach(in_array(0, $selected, true) ? array(0) : array_unique($selected) as $id) {
			$count += $ui->queue('unban', $id, '*', $form == 'unban_all' ? '*' : fail2ban_net::PERMANENT_JAIL);
		}
		if($count > 0) $msg = sprintf($wb[$form.'_queued_txt'], $count);
		else $error = $wb[empty($selected) ? 'error_select_server_txt' : $ui->problem()];
	} elseif($server_id != 0 && !isset($server_names[$server_id])) {
		$error = $wb['error_no_server_txt'];
	} else {
		$addresses = ($form == 'ban') ? $ui->addresses($ip_value, $wb, $error, 16, 32) : $ui->addresses($ip_value, $wb, $error);
		$count = 0;
		$done = array();
		$problems = array();
		foreach($addresses as $ip) {
			$problem = ($form == 'ban') ? $ui->banProblem($ip, $server_id) : '';
			if($problem == '' && $form == 'whitelist') {
				$result = $ui->addWhitelist($ip, $server_id, $ui->input('note'));
				if($result != 'added') $problem = $result == 'exists' ? 'error_exists_txt' : 'result_failed_txt';
			} elseif($problem == '') {
				$jobs = $ui->queue($form, $server_id, $ip, $form == 'ban' ? fail2ban_net::PERMANENT_JAIL : '*');
				$count = max($count, $jobs);
				if($jobs == 0) $problem = $ui->problem();
			}
			if($problem == '') $done[] = $ip;
			else $problems[$problem][] = $ip;
		}
		if($done) $msg = sprintf($wb[$form == 'whitelist' ? 'whitelist_added_txt' : $form.'_queued_txt'], implode(', ', $done), $count);
		if($problems) {
			//* only the refused addresses stay in the field
			$error = $ui->problemText($problems, $wb, count($addresses) > 1);
			$ip_value = implode(', ', array_merge(...array_values($problems)));
		}
	}
	if($error == '') $ui->redirect('monitor/fail2ban_'.$list.'.php', $msg);
}

$servers = array();
foreach($server_names as $id => $name) $servers[] = array('id' => $id, 'name' => $ui->esc($name), 'checked' => in_array($id, $selected, true) ? 1 : 0);
$app->tpl->setLoop('servers', $servers);
$app->tpl->setVar('all_checked', in_array(0, $selected, true) ? 1 : 0);
foreach(array('ip', 'server', 'servers', 'note') as $field) $app->tpl->setVar('has_'.$field, in_array($field, $fields, true) ? 1 : 0);
$app->tpl->setVar('title', $wb[$title]);
$app->tpl->setVar('description', $wb[$description]);
$app->tpl->setVar('button', $wb[$button]);
$app->tpl->setVar('removes', strpos($form, 'unban') === 0 ? 1 : 0);
$app->tpl->setVar('ban', $form == 'ban' ? 1 : 0);
$app->tpl->setVar('no_jail', empty($no_jail) ? '' : $ui->esc(sprintf($wb['no_permanent_jail_txt'], implode(', ', $no_jail))));
$app->tpl->setVar('link_save', $ui->escJs('monitor/fail2ban_edit.php?do=save&form='.$form));
$app->tpl->setVar('confirm', $ui->escJs($question != '' ? $wb[$question] : ''));
$app->tpl->setVar('check_field', $ui->escJs(in_array('ip', $fields, true) ? 'ip' : ''));
$app->tpl->setVar('list', 'monitor/fail2ban_'.$list.'.php');
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('error', nl2br($ui->esc($error)));
$app->tpl->setVar('ip_value', $ui->esc($ip_value));
$app->tpl->setVar('server_options', $ui->options(array(0 => $wb['all_servers_txt']) + $server_names, $server_id));
$app->tpl->setVar('note_value', $ui->esc($ui->input('note')));

$ui->show($wb);
