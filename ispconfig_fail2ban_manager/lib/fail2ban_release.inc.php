<?php

/*
 * The releases of this extension on GitHub, used by the panel and by the server part.
 */
class fail2ban_release {

	//* fixed here on purpose: nothing in the panel or the database can change the source of an update
	const URL = 'https://github.com/devilofhell87/ispconfig_fail2ban_manager/releases';

	/** Version of the latest release, false when it can not be determined */
	public function latest() {
		//* GitHub answers with a redirect to .../releases/tag/v<version>
		$curl = $this->request(self::URL.'/latest', 15);
		curl_setopt($curl, CURLOPT_NOBODY, true);
		curl_exec($curl);
		$target = (string)curl_getinfo($curl, CURLINFO_REDIRECT_URL);
		return preg_match('#^'.preg_quote(self::URL, '#').'/tag/v(\d+\.\d+\.\d+)$#D', $target, $match) ? $match[1] : false;
	}

	/** HTTPS only, curl checks the certificate */
	public function request($url, $timeout) {
		$curl = curl_init($url);
		curl_setopt($curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_FAILONERROR, true);
		curl_setopt($curl, CURLOPT_CONNECTTIMEOUT, 10);
		curl_setopt($curl, CURLOPT_TIMEOUT, $timeout);
		curl_setopt($curl, CURLOPT_USERAGENT, 'ispconfig_fail2ban_manager');
		return $curl;
	}

}
