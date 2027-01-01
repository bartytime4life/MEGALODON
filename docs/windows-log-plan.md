# Plan: which Windows logs show password theft

A plan from January 1, 2027. Nothing here is built, and no Windows setting was changed. The
[leftovers check](../windows/WINDOWS-MONITOR.md#check-for-password-stealer-leftovers) is separate. It looks for
what stays behind, while this page is about seeing the theft happen.

Three things stand out when a password stealer works. They describe what it does, not its name, so a renamed or
rebuilt copy still does them.

| What happens | Where Windows can show it | On by default? | Needs an administrator? | How noisy? |
| --- | --- | --- | --- | --- |
| A scheduled task is made and deleted within seconds, often to gain system rights | Security log, [4698 and 4699][tasks] | Expected off. Check on the PC. | To turn it on and to read it | [Low][tasks], says Microsoft. Updates also make and delete tasks, so the seconds between the two matter. |
| A program opens or debugs the browser to read its memory | [Sysmon event 10][events] | Off. Sysmon is an [optional feature][sysmon]. | To turn it on and to read it | [Noisy][events] unless it is limited to browsers. Antivirus opens them too. |
| The same, without Sysmon | No ordinary log that is practical at home. Event 4688 shows a browser that was started for debugging, and only if command lines are recorded. | Off | Yes | Every program start is recorded. |
| Something other than the browser unlocks its saved passwords | [Event 16385][dpapi] in the DPAPI Debug log, joined with 4688 to name the program | [Off][dpapi] | To turn it on and to read it | Not measured. Chrome and Edge unlock their own data all day. |
| Chrome refuses a program that asks for its key | [Event 257][chrome] from Chrome in the Application log | On with Chrome | No | Expected low. Edge, Brave and others were not confirmed. |

A stealer that runs inside the browser, or with system rights, can avoid the last two. No row sees a program that
only copies the password files.

## Ordinary logs or Sysmon

| | Ordinary Windows logs | Sysmon built into Windows 11 |
| --- | --- | --- |
| Covers | Tasks, and programs that Chrome refuses | Browser memory, and which program started which |
| Misses | Browser memory | Who unlocked saved passwords. It shows a task only as a command or a file, not as created and deleted. |
| To turn on | One audit setting, once, as administrator | The [Windows feature and its service][enable], as administrator, and a filter to keep up to date |
| Private data | Task contents | The [full command line][sysmon] of every program, which can hold passwords |
| Can go wrong | Small | It [cannot run beside the older download][sysmon]. That one has to be removed first. |

**Recommendation: start with the ordinary logs.** Read Chrome's event 257, which needs no setting, and turn on the
one audit setting for tasks. That covers two of the signs for little noise and adds no driver. Sysmon is the better
answer for browser memory. Add it later if the first step proves quiet and useful.

## If the owner says yes

1. Read both logs, for the last day only, and keep the time, event number, task name and program path. Leave out task
   contents and command lines.
2. Report a task that was made and deleted within 60 seconds, and any Chrome refusal. Say **unknown** when a log is
   off, was cleared or cannot be read.
3. Reading the Security log needs rights that the MEGALODON window does not have. The background monitor has them, so
   this part would belong there and need protection to be installed.
4. Measure on GitHub's Windows machines first, then for a week on the owner's PC with reporting only.

## Still to check on a real Windows 11 PC

Whether the task setting is off, how often ordinary updates make short-lived tasks, whether event 257 appears in
normal use, and whether the older Sysmon is installed. This plan rests on published pages, not on a test.

[tasks]: https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-other-object-access-events
[events]: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
[sysmon]: https://learn.microsoft.com/windows/security/operating-system-security/sysmon/overview
[enable]: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon
[dpapi]: https://security.googleblog.com/2024/04/detecting-browser-data-theft-using.html
[chrome]: https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html
