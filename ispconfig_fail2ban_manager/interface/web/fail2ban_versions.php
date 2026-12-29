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
$classes = array('current' => 'success', 'available' => 'warning', 'required' => 'danger', 'newer' => 'danger');
$fail2ban = array('ok' => 'fail2ban_running_txt', 'down' => 'fail2ban_down_txt', 'not_installed' => 'fail2ban_missing_txt');

$records = array();
foreach($ui->servers() as $server) {
	if($server['data'] === null) {
		$records[] = array('server' => $ui->esc($server['name']), 'version' => '-', 'class' => 'danger',
			'state' => $wb['version_none_txt'], 'fail2ban' => '-', 'reported' => '-');
		continue;
	}
	$version = $ui->version($server);
	$state = fail2ban_net::updateState($version);
	$status = $server['data']['status'];
	$records[] = array(
		'server' => $ui->esc($server['name']),
		'version' => $version != '' ? $ui->esc($version) : $wb['version_unknown_txt'],
		'class' => $classes[$state],
		'state' => $ui->esc(sprintf($wb['version_'.$state.'_txt'], fail2ban_net::VERSION)),
		'fail2ban' => isset($fail2ban[$status]) ? $wb[$fail2ban[$status]] : '-',
		'reported' => date($date_format, $server['created']),
		'stale' => $server['created'] < time() - FAIL2BAN_STALE_AFTER ? 1 : 0
	);
}
$app->tpl->setLoop('records', $records);
$app->tpl->setVar('master_version', $ui->esc(sprintf($wb['versions_desc_txt'], fail2ban_net::VERSION)));

$ui->show($wb);
