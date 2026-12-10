# Admin panel, organizations and group repositories

## Admin panel

`https://alloy.tg11.org/admin` is for site admins (people in `[accounts] admin_subjects` or `admin_group`, or made
admin with `alloy user set NAME --admin on` or from the panel). Signed-out visitors are sent to sign in, signed-in
non-admins get a 404. Every form carries the per-session CSRF token, and every change is written to the audit log
with the admin's name and IP.

| Page | What you can do |
|---|---|
| Overview | counts of users, orgs, repositories, active tokens, open support messages; recent activity; root expiry warning |
| Users | everyone who has signed in; per user: make or remove site admin, disable or enable (disabling ends their sessions and stops their tokens), sign out everywhere, revoke all their tokens, see their orgs, repositories, tokens and recent activity |
| Organizations | list, create (with a first owner) |
| Repositories | create hosted, proxy or group repositories; per repository: owner (a user or an org), visibility, people (read/write/admin), group member order |
| Tokens | every server and personal token; revoke; make a server token (shown once) |
| Audit log | newest first, filter by actor, action or target |
| Support | messages from `/support`; close or reopen |

You can't remove your own admin or disable yourself in the panel (so the last admin can't lock everyone out);
another admin or `alloy user set` on the server can. Deleting repositories is not in the panel.

## Organizations

An organization owns repositories together, like a GitHub or GitLab org. A repository is owned by one user or one
organization.

| Org role | In the organization | In its repositories |
|---|---|---|
| owner | change members, roles, details; make its repositories public or private | admin (publish, promote, delete) |
| maintainer | | write (publish, promote) |
| member | | read, private ones included |

Owners manage everything on `/orgs/<name>`; they don't need to be site admins. An organization always keeps at
least one owner, and can only be deleted (by a site admin) once it owns no repositories. People must have signed in
to Alloy once before they can be added. A direct repository membership and an org role combine: the higher wins.

CLI on the server:

```
alloy org create tg11 --owner trentongage11 --display-name "TG11"
alloy org member tg11 someone maintainer        # owner | maintainer | member | remove
alloy repo set userpkg --owner org:tg11
alloy org list
alloy org delete tg11                           # only once it owns no repositories
```

## Group repositories

A group puts several repositories of the same format behind one URL. For each request Alloy asks the members in
order and the first one that has the path answers. Hosted members are local lookups; proxy members ask their
upstream (a 404 there moves on to the next member). Members the visitor can't read are skipped for them. Nobody
uploads to a group; publish to one of its hosted members.

Supported: apt groups and Hugging Face groups. Raw packages already share one namespace, so they need no group.

```
alloy repo create all --type group --format apt --member tg11 --member ubuntu --member ubuntu-security
alloy repo group all tg11 ubuntu ubuntu-security   # change members / order later
```

One apt source then covers both your own suites and the mirror. Each index keeps the signature of the repository
it came from, so list every keyring:

```
Types: deb
URIs: https://alloy.tg11.org/apt/all
Suites: stable noble noble-updates noble-security
Components: main restricted universe multiverse
Signed-By: /etc/apt/keyrings/alloy.asc /usr/share/keyrings/ubuntu-archive-keyring.gpg
Enabled: yes
```

Suites are not merged: if two members both have a suite with the same name (say a hosted `stable` and a Debian
mirror's `stable`), the first member wins for that suite. Order hosted repositories first, or give suites distinct
names. `/browse/<group>/` lists the members' files merged the same way.
