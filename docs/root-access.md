# Who can become root

Root can read, change and delete everything on the computer. `megalodon access` lists every account that can become root, and the line, group or missing password that lets it.

```bash
sudo megalodon access check
```

Linux only. It needs root, because only root can read the rules. It changes nothing and tries nothing: no rule is run and no password is guessed.

## Read the answer

`ways` is the list. Each row names the account, what lets it in (`sudo`, a `group`, an open `socket` or the `account` itself), the file and line, and a judgement:

| Judgement | What it means |
| --- | --- |
| `full` | All of root. Your own account is usually here, and is meant to be |
| `full_with_exceptions` | All of root. A rule such as `ALL, !/bin/su` keeps nobody out, since a copy under another name still runs |
| `shell` | One program, but it opens a root shell or writes any file |
| `changeable` | One program, but this account can change that program or a folder on the way to it |
| `edits_root` | It edits a file that decides who is root, or what root runs |
| `needs_root_password` | Everything, but sudo asks for root's own password here |
| `command` | One command as root. It was **not judged further**. This does not say it is safe |

Most rows are a list to look through once, not a problem. Only three things are raised as findings:

- **`EMPTY_PASSWORD`** (high): an account with no password at all.
- **`ROOT_BY_NARROW_RULE`** (high): a rule that looks narrow but gives all of root, for an account that does not have all of root already.
- **`INTENDED_ACCESS_CHANGED`** (medium): a row you marked as intended is no longer what you marked.

To mark a row as intended, give its `id`:

```bash
sudo megalodon access allow "group:andy:docker"
```

It is quiet from then on, and raised again only if it changes, for example if the same rule stops asking for a password. The marks are kept in `~/.config/megalodon/root-access.json`, readable by that account only.

A rule for every account is one row. Accounts it leaves out are named in `except`, and an account that gets something different from it has its own row.

`gaps` is what could not be read. **If it is not empty, the list is not complete.**

## Groups that are as good as root

A member of `docker`, `lxd`, `incus-admin` or `microk8s` can start a container that holds the whole machine. A member of `disk` can read and write the drives directly. None of them is asked for a password. `megalodon containers check` reports a *new* member. This check also lists the ones who were there before you installed MEGALODON.

## Programs that hand over root

Each row was read in the program's own manual, which the name links to. Where the arguments are fixed in the rule, most of these are listed as `command` instead. Programs that take commands while they run (`vi`, `vim`, `nano`, `emacs`, `ed`, `less`, `more`, `man`, `git`, `visudo`) are reported either way.

| Program | Why | Safer |
| --- | --- | --- |
| [`vi`, `vim`](https://vimhelp.org/various.txt.html) | runs a shell command with `:!`, and writes to any name | `sudoedit FILE` |
| [`nano`](https://www.nano-editor.org/dist/latest/nano.1.html) | runs a command from its Execute prompt, and writes to any name | `sudoedit FILE` |
| [`emacs`](https://www.gnu.org/software/emacs/manual/html_node/emacs/Shell.html) | runs a shell command while it is open, and writes any file | `sudoedit FILE` |
| [`ed`](https://www.gnu.org/software/ed/manual/ed_manual.html) | runs a shell command with `!` | `sudoedit FILE` |
| [`less`](https://man7.org/linux/man-pages/man1/less.1.html) | runs a shell command with `!` | read the file through a group that may read it |
| [`more`](https://man7.org/linux/man-pages/man1/more.1.html) | runs a shell command with `!` | the same |
| [`man`](https://man7.org/linux/man-pages/man1/man.1.html) | opens a pager, which is usually `less` | no rule: reading a manual does not need root |
| [`git`](https://git-scm.com/docs/git-config) | runs the pager, editor and hooks its settings name | run it as the account that owns the folder |
| [`visudo`](https://www.sudo.ws/docs/man/visudo.man/) | edits the rules themselves | no rule: this is all of root |
| [`sh`, `dash`](https://man7.org/linux/man-pages/man1/dash.1.html) | is a shell | a rule for the one program wanted |
| [`bash`](https://man7.org/linux/man-pages/man1/bash.1.html) | is a shell | a rule for the one program wanted |
| [`zsh`](https://zsh.sourceforge.io/Doc/Release/Invocation.html) | is a shell | a rule for the one program wanted |
| [`env`](https://man7.org/linux/man-pages/man1/env.1.html) | starts the program it is given | a rule for that program |
| [`xargs`](https://www.man7.org/linux/man-pages/man1/xargs.1.html) | starts the program it is given | a rule for that program |
| [`find`](https://man7.org/linux/man-pages/man1/find.1.html) | starts programs with `-exec`, and deletes files | a script root owns, with fixed arguments |
| [`awk`](https://www.gnu.org/software/gawk/manual/html_node/I_002fO-Functions.html) | runs commands with `system()` | a script root owns |
| [`sed`](https://man7.org/linux/man-pages/man1/sed.1.html) | writes files, and GNU sed can run commands | `sudoedit FILE` |
| [`tar`](https://man7.org/linux/man-pages/man1/tar.1.html) | runs a command at each checkpoint, and writes files | fixed arguments, all of them |
| [`tee`](https://man7.org/linux/man-pages/man1/tee.1.html) | writes its input to any file | `sudoedit FILE` |
| [`cp`](https://man7.org/linux/man-pages/man1/cp.1.html) | writes any file | both names fixed in the rule |
| [`mv`](https://man7.org/linux/man-pages/man1/mv.1.html) | replaces any file | both names fixed in the rule |
| [`dd`](https://man7.org/linux/man-pages/man1/dd.1.html) | writes any file or drive | fixed arguments, all of them |
| [`rsync`](https://man7.org/linux/man-pages/man1/rsync.1.html) | starts the remote shell program it is given, and writes files | fixed arguments, all of them |
| [`python`](https://docs.python.org/3/library/os.html) | runs any code | a script root owns, in a folder root owns |
| [`perl`](https://perldoc.perl.org/functions/system) | runs any code | the same |
| [`ruby`](https://docs.ruby-lang.org/en/master/Kernel.html) | runs any code | the same |
| [`systemctl`](https://man7.org/linux/man-pages/man1/systemctl.1.html) | edits and starts services, which run as root | one action on one service: `systemctl restart NAME` |
| [`docker`, `podman`](https://docs.docker.com/engine/security/) | starts a container that can hold the whole machine | containers that run without root |
| [`apt`, `apt-get`](https://manpages.debian.org/unstable/apt/apt-get.8.en.html) | takes settings that name commands, and packages that run scripts as root | `apt-get update` and `apt-get upgrade` with no open arguments |
| [`dnf`](https://dnf.readthedocs.io/en/latest/command_ref.html) | installs packages, whose scripts run as root | fixed arguments, all of them |
| [`su`](https://www.man7.org/linux/man-pages/man1/su.1.html) | becomes root | name the one account: `su - NAME` |
| [`passwd`](https://man7.org/linux/man-pages/man1/passwd.1.html) | sets any account's password, root's too | name the one account |
| [`usermod`](https://man7.org/linux/man-pages/man8/usermod.8.html) | adds an account to any group, or changes its number | one fixed change |
| [`chmod`](https://man7.org/linux/man-pages/man1/chmod.1.html) | opens any file, or makes a program run as root | fixed arguments, all of them |
| [`chown`](https://man7.org/linux/man-pages/man1/chown.1.html) | gives any file to any account | fixed arguments, all of them |
| [`mount`](https://www.man7.org/linux/man-pages/man8/mount.8.html) | puts another folder or drive in place of a system one | one line in `/etc/fstab` and a rule for that folder |
| [`crontab`](https://man7.org/linux/man-pages/man1/crontab.1.html) | sets what root runs on a timer | no rule: this is all of root |

[`sudoedit`](https://www.sudo.ws/docs/man/sudo.man/) opens a copy of the file in your own editor, as you, and puts it back as root. No editor runs as root. Change rules only with `sudo visudo`, which checks them before saving: a broken rule file can lock you out of sudo.

Name each file in full. In a `sudoedit` rule, `*` does not go into folders below, but `sudoedit /etc/*` still takes in `/etc/passwd`, so it is raised. A rule for a harmless folder, such as `sudoedit /etc/nginx/*`, is not. sudo lets `*` stand for a space too, so a rule with several, such as `sudoedit /srv/*/*/*`, also allows a second file such as `/etc/passwd`, and is raised.

## What it cannot tell you

- **Other programs.** The table is short on purpose. Any other program is listed as `command`, and may still give root.
- **Flaws.** A bug in sudo, the kernel or a program is not looked for. `megalodon vulns check` lists waiting fixes.
- **What a script does.** It sees whether you can change a script that root runs, not what the script does.
- **Rules from a directory** (LDAP, SSSD), from sudo-rs's own file, or for a netgroup. Each is named in `gaps`.
- **Some regular expressions.** One with `[[:alpha:]]` or a backslash letter is named in `gaps`, and not judged.
- **Other roads to root**: polkit, `doas`, `setuid` programs, Linux capabilities and keys that sign in as root are not read here.
- **Rules its reader cannot give.** It uses sudo's own reader, [`cvtsudoers`](https://www.sudo.ws/docs/man/cvtsudoers.man/), and never guesses at a rule. Without it, or where a rule uses `CWD=`, what sudo allows is not known, and it says so.

## How it was tested

On 54 made-up computers, whose right answers were written down before the code was ([cases](../tests/fixtures/root_access/README.md)), and by hand on plain Ubuntu 26.04 in a container. Wildcard `sudoedit` rules were also compared with what sudo 1.9.15 really allowed, on thousands of random rules. That describes those cases. It is not a measure of accuracy on your computer. Fedora's own account and rule files, with one made-up account added, were also read correctly from a copy. It has not been run on a real Fedora, openSUSE or Arch computer.

## Run it every hour

`access` is one of root's [scheduled jobs](scheduling.md#the-jobs). Its findings, and the whole list, are under **Who can become root** in root's [security report](security-report.md). It only alerts. Nothing is ever removed or blocked because of it.
