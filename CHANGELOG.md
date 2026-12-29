# Changelog

## 1.10.3 - 2026-12-29

### Changed

- A server reports its new version as soon as it is installed. Before, **Updates** showed the update as running for up
  to one more minute.

## 1.10.2 - 2026-12-29

### Added

- **Permanent bans** shows who added a ban. For older bans the name comes from the latest jobs, when they are still
  there.

### Fixed

- The pages could no longer be scrolled when **Updates** was loaded again or left while the changelog was open.
- **Updates** does not load again by itself while the changelog is open.

## 1.10.1 - 2026-12-29

### Changed

- The buttons at the end of a row are icons with a title, like in the other lists of ISPConfig: shield (whitelist),
  clock (activity), bin (unban) and cloud (update). A legend below the list explains them.
- The icon of a pressed button turns into the turning cog of ISPConfig. Buttons for bans keep it until the servers are
  done, the latest jobs, updates and the search in the logs show it too.
- **Permanent bans, Latest jobs and Updates:** also with a number of rows, pages and sorting. Updates has a filter for
  the server.
- **Banned addresses** and **Permanent bans** show every address in one row, with all its servers and jails. The bin
  lifts all bans of the row.
- A permanent ban replaces the bans of the address in the other jails of the server. Existing duplicates are lifted too.
- The button for a permanent ban is now above the list **Permanent bans**, which has a filter.
- The form **Unban addresses** is gone, the bin of an address does the same.
- **Latest jobs** is a page of its own in the menu, with a filter. It shows the user who requested a ban or unban.
- The **Whitelist** shows who added an entry in a column of its own.
- **Activity** can be limited to a period, with a calendar for its start and its end.
- **Updates** has a button **Changelog** that shows the changes of the new version, or of all versions, in a popup.
- The page **Address log** is called **Activity**. Its table says which address and which servers it is waiting for.

## 1.10.0 - 2026-12-29

### Added

- The button **Check for updates** asks GitHub for the latest release right away.
- A message on the home page of the panel and an email tell administrators about a new version.
- Lists can be sorted and have pages and a number of rows, like the other lists of the panel. The whitelist has a
  filter.

### Changed

- The pages follow the other modules of ISPConfig: buttons above the list open a form of its own, everything that
  removes something is red with a bin.
- The section **Fail2ban** is below **System State (All Servers)**, no longer at the end of the menu.
- The page **Versions** is called **Updates**.
- Current version, new version and a summary for all servers are at the top of the page.
- The master comes first in the list and has a star.

## 1.9.1 - 2026-12-29

### Changed

- **Address log:** while servers have not answered yet, the table shows this with a spinner.
- `install.sh` says when the version is already installed and leaves its files alone. Missing or changed
  files are restored.
- On the master it says how to refresh the menu of the panel, which ISPConfig keeps in the session.

## 1.9.0 - 2026-12-29

Update the master **and every slave** by hand with `install.sh`. From the next version on the buttons
below do this.

### Added

- Page **Versions**: buttons to update one server or all of them. Each server downloads the latest
  release from GitHub and installs it.
- The page compares the servers with the latest release on GitHub and marks the master.

### Changed

- When an update fails, also one with `install.sh`, the previous version is restored.

## 1.8.0 - 2026-12-29

Update the master **and every slave**. Only from this version on a server reports its version.

### Added

- Page **Versions**: version of the extension on every server, whether it has to be updated, state of
  fail2ban and last report.
- **Banned addresses** warns when a server has to be updated.
- `./install.sh --versions` lists the same on the command line, compared with the unpacked package.

### Fixed

- After an update of a slave the extension list of ISPConfig kept showing the first installed version.
- `install.sh` refuses unknown options instead of installing.

## 1.7.0 - 2026-12-29

Update the master **and every slave**, one after the other. Until a slave is updated the panel shows no
data for it and runs no jobs there. Its bans and its whitelist stay active.

### Changed

- The extension, its package, files and database table are called `ispconfig_fail2ban_manager`, before
  `fail2ban_manager`. `install.sh` takes over the present installation with its whitelist and latest jobs.

## 1.6.4 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Changed

- All tables are always shown, an empty one says so: now also the entries of the address log.
- **Unban all permanent** is disabled instead of hidden while there are no permanent bans.

## 1.6.3 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Changed

- The section **Latest jobs** is always shown, also when the list is empty.

## 1.6.2 - 2026-12-29

Only the messages of the installer changed.

### Changed

- `install.sh` says whether the file of the jail for permanent bans was already present, created or updated.

## 1.6.1 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Changed

- The forms show an example of how to enter several addresses.
- The address filter of the list of bans shows "Search IP" while it is empty.

## 1.6.0 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Added

- **Several addresses at once** for ban, unban and whitelist, separated by commas, spaces or line breaks, up
  to 100. Addresses that are refused stay in the field, with the reason.
- The address fields are checked while you fill them in. A wrong address is marked in red and nothing is
  sent, also no confirmation is asked. The checks of the panel and of the servers stay.

### Changed

- **Latest jobs** lists 30 jobs instead of 10.

## 1.5.3 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Changed

- Empty address fields show "IP address or network" instead of an example address.

### Fixed

- A double click on **Unban** below "Unban an address", on **Add** in the whitelist or on **Search** in the
  address log led to an error page.

## 1.5.2 - 2026-12-29

Only the panel changed: when the servers run 1.5.0 or newer, updating the master is enough.

### Changed

- All buttons are disabled as soon as an action is confirmed. "Unban all" and "Unban all permanent" stay
  disabled while their job is waiting on every server.
- The page of the bans reloads by itself while jobs are waiting, unless something is being entered.

### Fixed

- Confirming an action twice in quick succession led to an error page.

## 1.5.1 - 2026-12-29

Only the panel changed: when the servers run 1.5.0, updating the master is enough.

### Changed

- The server selection for "Unban all permanent" is on the left, in line with the other forms.

## 1.5.0 - 2026-12-29

Update the master **and every slave**.

### Added

- **Permanent bans** have a list of their own below the ban form, with a button to remove all of them.
- **Clear list** below the latest jobs. Waiting jobs stay.

### Changed

- The list of bans, its filter and its total no longer contain the permanent bans.
- The panel speaks of permanent bans instead of the name of the jail.
- Buttons that have nothing to do are disabled instead of being replaced by "Waiting" or left out.

### Fixed

- Cleaning up old log searches could make servers skip new jobs after a restart of the database server.

## 1.4.0 - 2026-12-29

Update the master **and every slave**: the installer creates the new jail on each server.

### Added

- Jail `permanent-ban` for the bans from the panel. The installer asks fail2ban for its configuration
  directory, checks the configuration, loads the jail without lifting other bans and takes its file back
  if fail2ban does not accept it.
- Warning in the panel for servers where this jail does not run.

### Changed

- Bans from the panel are permanent and no longer ask for a jail.
- **Unban all** leaves the permanent bans alone.
- Uninstalling removes the jail and thereby lifts the permanent bans.

## 1.3.2 - 2026-12-29

Only the panel changed: when the servers run 1.3.0 or newer, updating the master is enough.

### Fixed

- The ban form offered jails for "All servers" that run on only some of them. It now offers the jails all
  servers have in common. Servers without a running jail do not count.

## 1.3.1 - 2026-12-29

Only the panel changed: when the servers run 1.3.0, updating the master is enough.

### Changed

- **Unban all:** "All servers" ticks and unticks all servers, and follows when they are ticked one by one.

## 1.3.0 - 2026-12-29

Update the master **and every slave**.

### Added

- **Unban all** section: lifts every ban on the selected servers or on all of them.

### Changed

- The ban form and the jail filter offer only the jails of the selected server.
- The same job is no longer queued twice, and an address that is already banned in a jail can not be
  banned there again. A repeated log search shows the one that is still waiting.
- Removed "Unban all" from the list of bans. To unban one address everywhere use **Unban an address**.

### Fixed

- A jail was missing in the panel when the server could not read its bans. It now stays selectable and
  the panel shows a warning.

## 1.2.0 - 2026-12-29

Update the master **and every slave**: a slave with an older version cannot answer log searches.

### Added

- **Address log** page: searches the fail2ban logs of all servers for an address, including rotated files
  and addresses that are no longer banned.
- **Log** action for every ban and for the latest jobs.

## 1.1.2 - 2026-12-29

### Changed

- The actions in the list of bans use the button style of the ISPConfig theme again, without styles of
  their own.

## 1.1.1 - 2026-12-29

### Changed

- Framed, colored buttons in the list of bans (reverted in 1.1.2).
- Column widths adjusted so that server names are cut off less often.

## 1.1.0 - 2026-12-29

### Added

- **Whitelist** action for every ban: lifts the bans of the address and adds it to the whitelist of all
  servers.

### Fixed

- Empty notice box when there was nothing to report, and blank rows in empty tables.
- Long IPv6 addresses were cut off.

## 1.0.0 - 2026-12-29

First version.

- List of the banned addresses of all servers, with filters.
- Unban in one jail or everywhere, manual ban.
- Central whitelist for all servers or a single one.
- Results of the latest jobs and warnings about servers that do not report.
- English and Italian texts.
