<?php

//* Adds the fail2ban pages to the menu of the monitor module, for administrators
if($app->auth->is_admin()) {
	$app->uses('functions,ispconfig_fail2ban_manager_ui');
	$fail2ban_texts = $app->ispconfig_fail2ban_manager_ui->texts();
	$module['nav'][] = array('title' => $fail2ban_texts['menu_txt'],
		'open' => 1,
		'items' => array(
			array('title' => $fail2ban_texts['bans_head_txt'],
				'target' => 'content',
				'link' => 'monitor/fail2ban_bans.php',
				'html_id' => 'fail2ban_bans'),
			array('title' => $fail2ban_texts['whitelist_head_txt'],
				'target' => 'content',
				'link' => 'monitor/fail2ban_whitelist.php',
				'html_id' => 'fail2ban_whitelist'),
			array('title' => $fail2ban_texts['log_head_txt'],
				'target' => 'content',
				'link' => 'monitor/fail2ban_log.php',
				'html_id' => 'fail2ban_log'),
			array('title' => $fail2ban_texts['versions_head_txt'],
				'target' => 'content',
				'link' => 'monitor/fail2ban_versions.php',
				'html_id' => 'fail2ban_versions')
		));
	unset($fail2ban_texts);
}
