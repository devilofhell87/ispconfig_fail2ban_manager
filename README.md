# Fail2ban Manager for ISPConfig

An ISPConfig 3.4 extension to manage fail2ban on all your servers from the panel of the master:
see who is banned and where, lift bans, ban addresses by hand, look up the history of an address and
keep one whitelist for every server.

- [Installation, update and removal](INSTALL.md)
- [Changelog](CHANGELOG.md)

## What it does

The extension adds four pages to **Monitor > System State (All Servers)**, visible to administrators only.

**Fail2ban Bans**

- Lists the bans of all servers with address, server, jail, start and end. Filter by address or
  network, server and jail, sort by any column. The buttons above the list open the forms to ban and unban.
- Actions for every ban:

  | Action | Effect |
  |---|---|
  | Bin | Unban: lifts the ban in this jail on this server |
  | Whitelist | Lifts all its bans and adds the address to the whitelist of all servers |
  | Log | Shows the log entries of the address on all servers |

- Unban one or more addresses or networks by hand in all jails, on one server or on all of them.
- **Unban all:** lift the bans on the servers you select, or on all of them. Permanent bans stay.
- **Ban addresses permanently**, or networks, on one server or on all of them. The ban survives
  restarts and stays until you remove it by hand. Permanent bans have a list of their own, with a button
  to remove all of them.
- Shows the result of the latest jobs, with a button to clear this list, and warns when a server stops reporting or its fail2ban is
  not running.

**Fail2ban Whitelist**

- Addresses and networks that are never banned, for all servers or for a single one, with a note.

**Fail2ban Address Log**

- Searches the fail2ban logs of all servers, or of one, for an address: why and when it was banned and
  unbanned. Works for addresses that are no longer banned and includes rotated log files.

**Fail2ban Updates**

- Shows the version of the extension on every server and which ones have to be updated.
- Updates one server or all of them to the latest release, see [Updates](#updates).

The pages are in English and Italian and follow the language of the ISPConfig user.

## Updates

- The master asks GitHub once an hour for the number of the latest release, the button **Check for updates**
  does it right away. No data about your servers is sent.
- A new version is announced once, with a message on the home page of the panel for administrators and with
  an email. It goes to the administrator address in **System > Main Config > Mail**, without one there is no
  email.
- With the button **Update** a server downloads that release from GitHub over HTTPS and installs it as
  root. The address of this repository is fixed in the extension: the panel can start an update, but it
  can not choose another source or an older version.
- When the update fails, the server restores its previous version and the page shows the reason.
- Nothing is updated without a click.

## How it works

It has to be installed on the master **and on every slave**: the master holds the panel pages and the
whitelist, each server talks to its own fail2ban.

- **Status:** every minute each server writes its bans to `monitor_data` in the master database.
- **Ban and unban:** the panel queues a job in `sys_remoteaction`. The server runs it within about a
  minute and reports the result.
- **Permanent bans:** go to a jail of their own, `permanent-ban`, which reads no log and has no ban time.
  The installer creates it as `jail.d/permanent-ban.local` in the configuration directory of fail2ban,
  the only file the extension adds there.
- **Whitelist:** stored in the table `ispconfig_fail2ban_manager_whitelist` on the master, which the slaves can
  only read. Each server adds the entries to its running jails with `addignoreip` and lifts existing
  bans of these addresses.

- **Address log:** a search is a job like a ban. Each server looks through its own log files and returns
  only the matching lines. The results are deleted by a later search once they are a day old.

Everything uses the database connection ISPConfig already has. No SSH access, open ports or extra
services are needed, and no existing file of fail2ban or ISPConfig is changed. Your own `ignoreip` settings stay in effect.

### Safeguards

A manual ban is refused for the address you are connected from, for addresses of your servers, for
whitelisted addresses and for networks larger than /16 (IPv4) or /32 (IPv6).

A job is not queued twice: a ban is refused while the address is already banned permanently or the same
job is still waiting, and the bin of a ban is disabled while an unban is waiting.

## Requirements

- ISPConfig 3.4 or newer on the master and the slaves (tested with 3.4.1)
- fail2ban 1.x on the servers to manage (tested with 1.1.0)

So far it has been tested in a simulated multi-server setup. Try it on the master and one slave before
you install it everywhere.

## Limits

- After a restart of fail2ban the whitelist is active again within about a minute. An address banned
  in the meantime is unbanned at the next run.
- How a permanent ban blocks an address depends on `banaction_allports` and `action` in your fail2ban
  configuration. By default all ports are blocked.
- Each server reports at most the newest 10,000 bans per jail. Unbanning by address also works for bans that are not listed.

- The address log reaches back as far as the log files kept on the server (see `logrotate`), and shows the
  newest 300 entries per server. It reads plain and `.gz` files. fail2ban has to write to
  a log file, not to syslog or the systemd journal.
- The complete, unfiltered log of a server is in ISPConfig itself: **Monitor > Logfiles > fail2ban-Log**.

## Development

`ispconfig_fail2ban_manager/` is the extension package, `ispconfig_fail2ban_manager/install/file.list` maps its files to
their place in ISPConfig.

Run the tests:

```bash
php tests/net_test.php
```

Build the package in `dist/`:

```bash
./build.sh
```

## License

BSD 3-Clause, see [LICENSE](LICENSE).
