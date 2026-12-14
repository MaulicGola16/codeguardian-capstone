---
title: OS Command Injection Defense Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - OS Command Injection Defense
url: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
doc_type: owasp
topic: command-injection
language: any
owasp_id: A03:2021
cwe_id: CWE-78
---

# OS Command Injection Defense

## How command injection works

Command injection happens when an application passes user-controlled text to a system
shell. Shell metacharacters such as `;`, `&&`, `|`, backticks and `$( )` let an attacker
append their own commands, which run with the application's privileges. A typical example
is a "ping this host" feature that runs `"ping -c 1 " + host` through a shell; the input
`8.8.8.8; cat /etc/passwd` runs a second command.

## Defence 1: avoid calling the shell at all

Most tasks have a library function that does the same job without a process: use
`shutil` and `pathlib` for files, `socket` for network checks, archive libraries instead
of calling `tar`. If no external process is needed, the vulnerability cannot exist.

## Defence 2: run the program directly with an argument list

When a program must be run, call it without a shell and pass the arguments as a list.
Each list element reaches the program as one argument, so metacharacters have no special
meaning. In Python use `subprocess.run(["ping", "-c", "1", host], check=True)` and never
`shell=True`, `os.system` or `os.popen` with input. In Node.js use `execFile` or `spawn`
with an argument array, not `exec`. Put `--` before user-supplied values where the program
supports it, so input cannot be read as an option.

## Defence 3: validate input with an allow-list

Even without a shell, validate each argument: a host name should match a strict pattern
(letters, digits, dots and hyphens), a number should be parsed as an integer, a file name
should be checked against an allowed set. Reject rather than try to escape.
`shlex.quote` is a last resort when a shell truly cannot be avoided.

## Defence 4: least privilege

Run the application with an account that has only the permissions it needs, inside a
container or sandbox, so a successful injection has limited impact.
