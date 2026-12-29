<?php

//* Adds the fail2ban pages to the section "System State (All Servers)" of the monitor module, for administrators
if($app->auth->is_admin()) {
	$app->uses('functions,ispconfig_fail2ban_manager_ui');
	$fail2ban_texts = $app->ispconfig_fail2ban_manager_ui->texts();
	$fail2ban_items = array();
	foreach(array('bans', 'whitelist', 'log', 'versions') as $fail2ban_page) {
		$fail2ban_items[] = array('title' => $fail2ban_texts['menu_'.$fail2ban_page.'_txt'],
			'target' => 'content',
			'link' => 'monitor/fail2ban_'.$fail2ban_page.'.php',
			'html_id' => 'fail2ban_'.$fail2ban_page);
	}
	//* the section with the overview of all servers, a section of its own if ISPConfig changes its menu
	$fail2ban_section = null;
	foreach($module['nav'] as $fail2ban_key => $fail2ban_nav) {
		if(in_array('system', array_column($fail2ban_nav['items'], 'html_id'), true)) $fail2ban_section = $fail2ban_key;
	}
	if($fail2ban_section !== null) $module['nav'][$fail2ban_section]['items'] = array_merge($module['nav'][$fail2ban_section]['items'], $fail2ban_items);
	else $module['nav'][] = array('title' => 'Fail2ban', 'open' => 1, 'items' => $fail2ban_items);
	unset($fail2ban_texts, $fail2ban_items, $fail2ban_page, $fail2ban_section, $fail2ban_key, $fail2ban_nav);
}
