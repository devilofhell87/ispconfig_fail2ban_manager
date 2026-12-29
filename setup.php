<?php

/*
 * Called by install.sh. Uses the extension framework of ISPConfig with the package from this
 * directory instead of a download from the repository.
 */
if(php_sapi_name() != 'cli') die();
require '/usr/local/ispconfig/server/lib/config.inc.php';
require '/usr/local/ispconfig/server/lib/app.inc.php';
$app->setCaller('server');
$app->uses('system,extension_installer');
$app->load('extension_installer_base');

//* A process of its own, started below: it uses the installed files only
if(isset($argv[1]) && $argv[1] == '--report') {
	$app->uses('fail2ban_net,ispconfig_fail2ban_manager');
	exit($app->ispconfig_fail2ban_manager->report() ? 0 : 1);
}

$name = 'ispconfig_fail2ban_manager';
$base = '/usr/local/ispconfig/extensions';
$target = $base.'/'.$name;
$old_name = 'fail2ban_manager';	//* before 1.7.0
$installer = $app->extension_installer;
require __DIR__.'/'.$name.'/lib/fail2ban_net.inc.php';
require __DIR__.'/'.$name.'/install/permanent_jail.inc.php';
$jail = new fail2ban_permanent_jail(fail2ban_net::PERMANENT_JAIL);

function fail2ban_finish($ok, $text) {
	global $installer;
	foreach($installer->getErrors() as $error) fwrite(STDERR, $error."\n");
	$ok = $ok && empty($installer->getErrors());
	if($ok) {
		//* a slave may not update its entry in the list of extensions, only delete and insert it
		$GLOBALS['app']->dbmaster->query('DELETE FROM monitor_data WHERE type = ? AND server_id = ?', 'extensions', $GLOBALS['conf']['server_id']);
		$installer->scan_extensions();
	}
	echo ($ok ? $text : 'Failed, see the messages above and /var/log/ispconfig/ispconfig.log.')."\n";
	exit($ok ? 0 : 1);
}

//* Are all files of this package in place and unchanged?
function fail2ban_complete($package, $target) {
	exec('diff -rq -x active -x dbversion -x license '.escapeshellarg($package).' '.escapeshellarg($target).' 2>&1', $out, $ret);
	if($ret != 0 || !is_file($target.'/active')) return false;
	foreach(file($package.'/install/file.list', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
		$parts = explode(':', trim($line));
		if($parts[0] != 'c') continue;
		$file = '/usr/local/ispconfig/'.$parts[2];
		if(!is_file($file) || hash_file('sha256', $file) !== hash_file('sha256', $package.'/'.$parts[1])) return false;
	}
	return true;
}

//* The panel keeps its menu in the session
function fail2ban_menu_hint() {
	global $conf;
	if(empty($conf['dbmaster_host']) || ($conf['dbmaster_host'] == $conf['db_host'] && $conf['dbmaster_database'] == $conf['db_database'] && $conf['dbmaster_port'] == $conf['db_port'])) {
		return "\nIn the panel, open another module such as Sites and then Monitor again to see new menu entries.";
	}
	return '';
}

//* Tell the panel about the new version right away. When this fails, the report of the next minute does it.
function fail2ban_report($ok) {
	if($ok) exec('timeout 60 '.escapeshellarg(PHP_BINARY).' -q -d disable_classes= -d disable_functions= -d open_basedir= '.escapeshellarg(__FILE__).' --report > /dev/null 2>&1');
}

//* The extension also works without the jail, except for bans from the panel
function fail2ban_install_jail($ok) {
	global $jail;
	if(!$ok) return;
	list($created, $message) = $jail->install();
	if($created) echo $message."\n";
	else fwrite(STDERR, 'WARNING: '.$message."\nBans from the panel do not work on this server until this is solved. Then run install.sh again.\n");
}

if(!is_object($app->db) || !is_object($app->dbmaster)) fail2ban_finish(false, '');

//* Compares the servers with the version of this package
if(isset($argv[1]) && $argv[1] == '--versions') {
	$latest = fail2ban_net::VERSION;
	$texts = array('current' => 'up to date', 'available' => 'update to '.$latest.' available', 'required' => 'UPDATE to '.$latest.' required', 'newer' => 'newer than this package');
	$line = "%-40s %-18s %s\n";
	printf($line, 'SERVER', 'VERSION', 'STATUS');
	$servers = $app->dbmaster->queryAllRecords('SELECT server_id, server_name FROM server WHERE active = 1 ORDER BY server_name');
	if(!is_array($servers)) fail2ban_finish(false, '');
	foreach($servers as $server) {
		$report = $app->dbmaster->queryOneRecord('SELECT data, created < UNIX_TIMESTAMP() - 300 AS stale FROM monitor_data WHERE type = ? AND server_id = ? ORDER BY created DESC', $name, $server['server_id']);
		$data = is_array($report) ? json_decode($report['data'], true) : null;
		if(!is_array($data)) {
			printf($line, $server['server_name'], '-', 'NO DATA, install or update the extension there');
			continue;
		}
		$version = isset($data['version']) ? $data['version'] : '';
		printf($line, $server['server_name'], $version != '' ? $version : 'older than 1.8.0', $texts[fail2ban_net::updateState($version)].($report['stale'] ? ', but no report for more than 5 minutes' : ''));
	}
	exit(0);
}

if(isset($argv[1]) && $argv[1] == '--uninstall') {
	$ok = $installer->uninstall_extension(!is_dir($target) && is_dir($base.'/'.$old_name) ? $old_name : $name);
	if($ok) {
		list($removed, $message) = $jail->uninstall();
		if($message != '') fwrite($removed ? STDOUT : STDERR, $message."\n");
	}
	fail2ban_finish($ok, 'Uninstalled.');
}

$version = trim(file_get_contents(__DIR__.'/'.$name.'/version'));
//* Take over an installation with the old name. The master database follows with install/incremental/upd_0001_master.sql.
if(is_dir($base.'/'.$old_name)) {
	$installer->disable_files($old_name);
	if(is_file($target.'/dbversion')) exec('rm -rf '.escapeshellarg($base.'/'.$old_name));
	else {
		exec('rm -rf '.escapeshellarg($target));
		if(!rename($base.'/'.$old_name, $target)) fail2ban_finish(false, '');
	}
	$temp = '/usr/local/ispconfig/server/temp/';
	if(is_file($temp.$old_name.'_whitelist.json')) rename($temp.$old_name.'_whitelist.json', $temp.$name.'_whitelist.json');
	$app->db->query('DELETE FROM sys_cron WHERE name = ?', 'cronjob_'.$old_name);
	$app->dbmaster->query('DELETE FROM monitor_data WHERE type = ? AND server_id = ?', $old_name, $conf['server_id']);
	echo 'Renamed the extension from '.$old_name.' to '.$name.".\n";
}

//* The same version again: only repair what is missing. The rights in the master database can get lost with an ISPConfig update.
$same = is_file($target.'/dbversion') && trim((string)@file_get_contents($target.'/version')) === $version;
if($same && fail2ban_complete(__DIR__.'/'.$name, $target)) {
	$ok = $installer->run_sql_migrations($name) && $installer->register_master_grants($name);
	fail2ban_install_jail($ok);
	fail2ban_finish($ok, 'Version '.$version.' is already installed, nothing to update.');
}

//* The framework writes dbversion after the install SQL: without it an earlier install stopped half way
$update = is_file($target.'/dbversion');
$new = $base.'/.'.$name.'.new';
$old = $base.'/.'.$name.'.old';
if(!is_dir($base)) mkdir($base, 0750, true);
exec('rm -rf '.escapeshellarg($new).' '.escapeshellarg($old));
exec('cp -r '.escapeshellarg(__DIR__.'/'.$name).' '.escapeshellarg($new), $out, $ret);
if($ret != 0) fail2ban_finish(false, '');
exec('chown -R root:ispconfig '.escapeshellarg($new).' && chmod -R 750 '.escapeshellarg($new));

if(!$update) {
	exec('rm -rf '.escapeshellarg($target));
	if(!rename($new, $target)) fail2ban_finish(false, '');
	//* the framework skips the download when the directory exists
	$ok = $installer->install_extension($name);
	fail2ban_install_jail($ok);
	fail2ban_report($ok);
	fail2ban_finish($ok, 'Version '.$version.' installed.'.fail2ban_menu_hint());
}

//* Same steps as update_extension() of the framework, without the download
foreach(array('license', 'dbversion') as $file) {
	if(is_file($target.'/'.$file)) copy($target.'/'.$file, $new.'/'.$file);
}
$installer->disable_files($name);
if(!rename($target, $old)) fail2ban_finish(false, '');
$ok = rename($new, $target) && $installer->run_sql_migrations($name) && $installer->register_master_grants($name) && $installer->enable_files($name);
if($ok) exec('rm -rf '.escapeshellarg($old));
else {
	$installer->disable_files($name);
	exec('rm -rf '.escapeshellarg($target));
	if(rename($old, $target) && $installer->enable_files($name)) fwrite(STDERR, "The update failed, the previous version was restored.\n");
}
fail2ban_install_jail($ok);
fail2ban_report($ok);
fail2ban_finish($ok, ($same ? 'Version '.$version.' was already installed, its files were restored.' : 'Updated to version '.$version.'.').fail2ban_menu_hint());
