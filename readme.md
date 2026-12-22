# IL-189 CyPat Scripts

These are the scripts team IL-189 used for the CyberPatriot competition. They were **last used in
2024 and are not maintained**. Read a script before you run it, and try it on a throwaway VM first:
most of them change system settings straight away and do not make backups.

If you use this, please star the repo and send us a message.

## Linux/hardening.sh

One documented script with the sudo, IPv4-forwarding and AIDE steps from the older scripts, for
Debian and Ubuntu. See what it would do first, then run it:

```bash
sudo ./Linux/hardening.sh --dry-run
sudo ./Linux/hardening.sh
```

| Step | What it does | Before you run it |
|---|---|---|
| `sudo` | Sets safer sudo defaults and makes every rule ask for a password | Admin users need a password, or they lose sudo |
| `ipv4` | Turns IPv4 forwarding off | Skip it on routers, VPN servers and Docker hosts |
| `aide` | Creates the AIDE baseline if there is none | Needs `apt install aide`; can take a long time |

Name steps to run only those, for example `sudo ./Linux/hardening.sh sudo ipv4`. Edited files are
backed up under `/var/backups/cypat-hardening/`, and sudo files are checked with `visudo` before they
are installed. `bash Linux/test-hardening.sh` tests it in a temporary directory.

## Debian upgrade (older script)

```bash
sudo apt install git && cd /tmp && git clone https://github.com/jpat-12/cypat.git && cd cypat/Linux/Debian/ && chmod +x debian-secure.sh && ./debian-secure.sh
```
