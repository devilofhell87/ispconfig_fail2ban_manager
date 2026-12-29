<?php

require_once '../../lib/config.inc.php';
require_once '../../lib/app.inc.php';

$app->uses('functions,fail2ban_net,ispconfig_fail2ban_manager_ui');
$ui = $app->ispconfig_fail2ban_manager_ui;
$wb = $ui->init();

$app->uses('tpl');
$app->tpl->newTemplate('form.tpl.htm');
$app->tpl->setInclude('content_tpl', 'templates/fail2ban_versions.htm');

//* a server that has not reported for this long is shown as such
const FAIL2BAN_STALE_AFTER = 300;

$date_format = $app->lng('conf_format_datetime');
if($date_format == 'conf_format_datetime') $date_format = 'Y-m-d H:i';
$classes = array('current' => 'success', 'available' => 'warning', 'required' => 'danger');
$fail2ban = array('ok' => 'fail2ban_running_txt', 'down' => 'fail2ban_down_txt', 'not_installed' => 'fail2ban_missing_txt');

$servers = $ui->servers();
$msg = '';
$error = '';
$do = $_SERVER['REQUEST_METHOD'] == 'POST' ? $ui->input('do') : '';
if($do != '') $app->auth->csrf_token_check();

//* Ask GitHub right now. The session keeps the answer until the master knows it too, within an hour.
$checked = isset($_SESSION['fail2ban_latest']) ? $_SESSION['fail2ban_latest'] : '';
if($do == 'check') {
	$app->uses('fail2ban_release');
	$answer = $app->fail2ban_release->latest();
	if($answer === false) $error = $wb['error_check_txt'];
	else $checked = $_SESSION['fail2ban_latest'] = $answer;
}

//* the latest release as the master knows it, or what is already installed somewhere
$release = $checked;
$latest = fail2ban_net::VERSION;
foreach($servers as $server) {
	$known = isset($server['data']['latest']) && is_string($server['data']['latest']) ? $server['data']['latest'] : '';
	if($release == '') $release = $known;
	foreach(array($checked, $known, $ui->version($server)) as $version) {
		if(preg_match('/^\d+\.\d+\.\d+$/D', $version) && version_compare($version, $latest, '>')) $latest = $version;
	}
}

//* the popup with the changes: of the new version, or of the present one when there is none
if($ui->input('show') == 'changelog') {
	$app->uses('fail2ban_release');
	if(!isset($_SESSION['fail2ban_changelog'][$latest])) {
		$text = $app->fail2ban_release->changelog($latest);
		$html = $text === false ? '' : $app->fail2ban_release->changes($text, fail2ban_net::VERSION, $latest);
		if($html != '') $_SESSION['fail2ban_changelog'] = array($latest => array('html' => $html, 'all' => $app->fail2ban_release->changes($text, '0.0.0', $latest)));
	}
	header('Content-Type: application/json; charset=utf-8');
	die(json_encode(isset($_SESSION['fail2ban_changelog'][$latest]) ? $_SESSION['fail2ban_changelog'][$latest] : array('html' => ''), JSON_INVALID_UTF8_SUBSTITUTE));
}

//* Which servers can be updated from here
$updates = $ui->updates();
$can_update = array();
$by_hand = array();
$outdated = 0;
foreach($servers as $id => $server) {
	$version = $ui->version($server);
	if($server['data'] !== null && fail2ban_net::updateState($version, $latest) == 'current') continue;
	$outdated++;
	if($server['data'] === null) continue;
	if($version == '' || version_compare($version, fail2ban_net::UPDATE_VERSION, '<')) $by_hand[] = $server['name'];
	elseif(!isset($updates[$id]) || !$updates[$id]['running']) $can_update[$id] = $id;
}

if($do == 'update') {
	$server_id = $app->functions->intval($ui->input('server'));
	$count = 0;
	foreach($can_update as $id) {
		if(($server_id == 0 || $server_id == $id) && $ui->queueUpdate($id)) {
			$count++;
			unset($can_update[$id]);
		}
	}
	if($count > 0) $msg = sprintf($wb['update_queued_txt'], $count);
	else $error = $wb['error_no_update_txt'];
	$updates = $ui->updates();
}

//* a new version shows next to the button
$is_new = version_compare($latest, fail2ban_net::VERSION, '>');
if($do == 'check' && $error == '' && !$is_new) $msg = $wb['check_current_txt'];

$filter = $ui->filter('versions', array('search_name'));
$records = array();
$refresh = false;
foreach($servers as $id => $server) {
	$record = array('first' => 0, 'server' => $server['name'], 'number' => '', 'created' => $server['created'], 'version' => '-', 'class' => 'danger', 'state' => $wb['version_none_txt'],
		'fail2ban' => '-', 'reported' => '-', 'can_update' => isset($can_update[$id]) ? 1 : 0,
		'link_update' => $ui->escJs('monitor/fail2ban_versions.php?do=update&server='.$id),
		'confirm_update' => $ui->escJs(sprintf($wb['confirm_update_txt'], $server['name'])));
	if($server['data'] !== null) {
		$version = $ui->version($server);
		$state = fail2ban_net::updateState($version, $latest);
		$status = $server['data']['status'];
		$record['is_master'] = $record['first'] = empty($server['data']['master']) ? 0 : 1;
		//* 1.10.0 is newer than 1.9.1
		$record['number'] = $version != '' ? vsprintf('%04d%04d%04d', array_pad(array_map('intval', explode('.', $version)), 3, 0)) : '';
		$record['version'] = $version != '' ? $ui->esc($version) : $wb['version_unknown_txt'];
		$record['class'] = $classes[$state];
		$record['state'] = $ui->esc(sprintf($wb['version_'.$state.'_txt'], $latest));
		$record['fail2ban'] = isset($fail2ban[$status]) ? $wb[$fail2ban[$status]] : '-';
		$record['reported'] = date($date_format, $server['created']);
		$record['stale'] = $server['created'] < time() - FAIL2BAN_STALE_AFTER ? 1 : 0;
		if(isset($updates[$id]) && $state != 'current') {
			$job = $updates[$id];
			if($job['running']) {
				$record['class'] = 'info';
				$record['state'] = $wb['update_running_txt'];
				$record['running'] = 1;
				//* a server that has not answered for a while is not worth reloading for
				if($job['tstamp'] > time() - FAIL2BAN_STALE_AFTER) $refresh = true;
			} elseif($job['state'] == 'error') {
				$text = 'result_'.$job['response'].'_txt';
				$record['class'] = 'danger';
				$record['state'] .= '. '.$wb[isset($wb[$text]) ? $text : 'result_update_failed_txt'];
			}
		}
	}
	if($filter['search_name'] == '' || stripos($server['name'], $filter['search_name']) !== false) $records[] = $record;
}
$records = $ui->page('versions', 'monitor/fail2ban_versions.php', array('server', 'number', 'state', 'fail2ban', 'created'), array('server', 'asc'), $records);
foreach($records as $key => $record) $records[$key]['server'] = $ui->esc($record['server']);
$app->tpl->setVar('search_name', $ui->esc($filter['search_name']));
$app->tpl->setLoop('records', $records);
$app->tpl->setVar('msg', $ui->esc($msg));
$app->tpl->setVar('error', $ui->esc($error));
$app->tpl->setVar('description', $ui->esc(sprintf($wb['versions_desc_txt'], fail2ban_net::VERSION)));
$app->tpl->setVar('new_version', $is_new ? $ui->esc(sprintf($wb['versions_new_txt'], $latest)) : '');
$app->tpl->setVar('no_release', $release == '' && !$is_new ? $wb['versions_no_release_txt'] : '');
$app->tpl->setVar('summary', $ui->esc($outdated ? sprintf($wb['versions_outdated_txt'], $outdated) : $wb['versions_all_current_txt']));
$app->tpl->setVar('summary_class', $outdated ? 'warning' : 'success');
$app->tpl->setVar('summary_icon', $outdated ? 'fa-arrow-circle-up' : 'fa-check-circle');
$app->tpl->setVar('by_hand', $by_hand ? $ui->esc(sprintf($wb['update_by_hand_txt'], implode(', ', $by_hand))) : '');
$app->tpl->setVar('can_update_any', $can_update ? 1 : 0);
$app->tpl->setVar('confirm_update_all', $ui->escJs($wb['confirm_update_all_txt']));
foreach(array('changelog_all', 'changelog_latest') as $text) $app->tpl->setVar($text, json_encode($wb[$text.'_txt'], JSON_HEX_TAG | JSON_HEX_AMP));
$app->tpl->setVar('changelog_error', json_encode($wb['error_changelog_txt'], JSON_HEX_TAG | JSON_HEX_AMP));
$app->tpl->setVar('refresh', $refresh ? bin2hex(random_bytes(4)) : '');

$ui->show($wb);
