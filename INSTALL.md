# Installation

## Where to install it

On the master **and on every slave** whose fail2ban you want to manage.

| Server | What the extension does there |
|---|---|
| Master | Panel pages, whitelist, and its own fail2ban if it has one |
| Slave | Reports its bans, runs ban, unban and log jobs, applies the whitelist |

A slave without the extension shows up in the panel as "no data" and cannot be managed.

## Requirements

- ISPConfig 3.4 or newer on the master and the slaves
- fail2ban 1.x on the servers to manage
- Root access to each server

## Install

Do this as root on the **master first**, then on each slave. The master creates the whitelist table and
gives the slaves the right to read it.

1. Download `ispconfig_fail2ban_manager-<version>.tar.gz` from the
   [releases](https://github.com/devilofhell87/ispconfig_fail2ban_manager/releases), copy it to the server and
   unpack it:

   ```bash
   tar xzf ispconfig_fail2ban_manager-*.tar.gz
   ```

2. Run the installer:

   ```bash
   ./ispconfig_fail2ban_manager/install.sh
   ```

   It ends with `Version <version> installed.`

   The installer also creates the jail `permanent-ban` for the bans from the panel, in the configuration
   directory fail2ban uses on that system, and reloads fail2ban. The present bans stay active. Entries
   of the whitelist are active again within about a minute.

3. When all servers are done, log out of the panel and in again as administrator. The pages are in
   **Monitor > Fail2ban > Banned addresses**.

Instead of the package you can use a copy of the repository and run its `install.sh`.

## Check that it works

1. After about two minutes **Banned addresses** shows no warnings about missing or old data. A server
   without fail2ban, for example the master, is reported as "fail2ban is not installed".
2. Ban a test address such as `192.0.2.1`. **Latest jobs** shows "Banned" within about a
   minute. Then unban it in the list of permanent bans.
3. Add a test address to the whitelist, wait a minute and look at the ignore list on a slave. Replace
   `sshd` with one of your jails:

   ```bash
   fail2ban-client get sshd ignoreip
   ```

4. Press **Log** next to a ban or a job. The entries appear within about a minute.

## Update

Open **Monitor > Fail2ban > Updates** and press **Update** next to a server, or **Update all**. It takes
one to two minutes. The servers need access to `github.com` and `release-assets.githubusercontent.com` over HTTPS, for
the button **Changelog** the server of the panel also `raw.githubusercontent.com`.

Servers with a version before 1.9.0, or without access to GitHub, are updated by hand: unpack the new
version and run `install.sh` again, on the master first and then on each slave. It ends with
`Updated to version <version>.`

The whitelist and all bans are kept in both cases.

Keep the same version on all servers. The [changelog](CHANGELOG.md) lists what changed.

The page **Updates** shows which servers have to be updated. To see it on the command line, run this on
the master. It compares the servers with the unpacked version and changes nothing:

```bash
./ispconfig_fail2ban_manager/install.sh --versions
```

### From a version before 1.7.0

The extension was called `fail2ban_manager`. The installer takes the present installation over, with its
whitelist and permanent bans. Update the master first and then every slave right after it: until then the
panel shows no data for a slave and runs no jobs there. Its bans and its whitelist stay active.

### After an ISPConfig update

Check **Monitor > Fail2ban > Banned addresses** for warnings. If the pages or the data are missing, run `install.sh` again
on the servers concerned.

## Uninstall

Run this on the **slaves first and on the master last**:

```bash
./ispconfig_fail2ban_manager/install.sh --uninstall
```

Each server removes the whitelist entries the extension added to its running fail2ban. On the master
this also **deletes the whitelist**. The jail `permanent-ban` is removed, which lifts the permanent bans.
All other bans and the rest of the fail2ban configuration stay as they are.

## Troubleshooting

Messages are in `/var/log/ispconfig/ispconfig.log` on the server concerned:

```bash
grep ispconfig_fail2ban_manager /var/log/ispconfig/ispconfig.log
```

| Problem | What to do |
|---|---|
| **Updates** says that an update failed | The text names the reason. For a download, check on that server that `curl -sIL https://github.com` answers. For the installation, look at the messages in the log. |
| No section **Fail2ban** in the Monitor menu, or an entry is missing there | Open another module such as **Sites**, then **Monitor** again: ISPConfig keeps the menu in the session, reloading the page is not enough. The pages are for administrators only. |
| "no data" for a server | Install the extension there. If it is installed, check that the ISPConfig cron job of root runs. |
| "the data is old" | The ISPConfig cron job of that server no longer runs, or it cannot reach the master database. |
| "fail2ban is not running" | Check the service on that server: `systemctl status fail2ban` |
| "the bans of jail ... could not be read" | Run `fail2ban-client get <jail> banip --with-time` on that server and check its error message. |
| `WARNING` about the jail `permanent-ban` during the installation | The message names the reason, usually an error in the present fail2ban configuration. Solve it, check with `fail2ban-client -t` and run `install.sh` again. Everything else works meanwhile. |
| "Permanent bans are not set up on ..." | Run `install.sh` on that server, version 1.4.0 or newer, and wait a minute. |
| "Unban all" or "Unban all permanent" fails on a server | Update the extension there to 1.5.0 or newer. |
| "the log could not be read" for a server | Update the extension there to 1.2.0 or newer. |
| "unable to read the whitelist from the master database" in the log | The slave lacks the right to read the table. Run `install.sh` again on the master. If the log of the master says that the grants were not applied, follow the hint given there. |
| The extension is not in the *Extension Installer* of the panel | That list only shows extensions of the official repository. `ispc extension list` also shows this one. |
