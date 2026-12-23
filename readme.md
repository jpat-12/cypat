# IL-189 CyPat Scripts

Scripts that team IL-189 used in **CyberPatriot**, a US school competition where teams find and fix security problems
on practice Windows and Linux computers.

> **Not maintained.** They were last used in 2024. Most of them change system settings straight away and don't make
> backups. **Try them only on a throwaway virtual machine**, never on a computer you need. Read a script before you
> run it.

**In the competition?** Check the current CyberPatriot rules before you use anyone else's scripts. Some scripts here
came from other teams, and at least one (`Windows/Bat/Script 1/secure.bat`) says that other teams may not use it.

## Start here: `Linux/hardening.sh`

This is the one script that is documented, tested and makes backups. It is for Debian and Ubuntu.

1. Get the files:

   ```bash
   sudo apt install git
   git clone https://github.com/jpat-12/cypat.git
   cd cypat
   ```

2. See what it would change. This changes nothing:

   ```bash
   sudo bash Linux/hardening.sh --dry-run
   ```

3. Run it:

   ```bash
   sudo bash Linux/hardening.sh
   ```

| Step | What it does | Before you run it |
|---|---|---|
| `sudo` | Sets safer rules for `sudo` (running commands as administrator) and makes it always ask for a password | Admin users need a password, or they lose `sudo` |
| `ipv4` | Stops the computer from passing on network traffic for others | Skip it on routers, VPN servers and Docker hosts |
| `aide` | Records what the system files look like now, so later changes can be found | Needs `sudo apt install aide`, and can take a long time |

To run only some steps, name them: `sudo bash Linux/hardening.sh sudo ipv4`.

**To undo it,** copy the files back from `/var/backups/cypat-hardening/<date and time>/`, and delete the two files it
adds: `/etc/sudoers.d/90-hardening` and `/etc/sysctl.d/99-hardening.conf`.

## The older scripts

No backups and no undo. Virtual machine only.

| Script | For | What it does |
|---|---|---|
| `Linux/Debian/debian-secure.sh` | Debian | Asks its way through firewall, SSH, updates, FTP and unwanted software |
| `Linux/Ubuntu/Shell/ubuntu-secure.sh` | Ubuntu | The same steps for Ubuntu |
| `Linux/Debian/user-manager.sh`, `Linux/Ubuntu/Shell/user-manager.sh` | Debian, Ubuntu | **Deletes users** who aren't on the lists you type in, and changes passwords |
| `Linux/Ubuntu/Shell/misc.sh` | Ubuntu | Looks for rootkits and backdoors |
| `Linux/Ubuntu/Python/securelinux.py` | Ubuntu | Runs all the Python scripts in its folder. **It shuts the computer down** unless you type the exact answer it checks for. Read the file first |
| `Windows/Bat/Script 1/secure.bat` | Windows 10, Server 2019 | Asks yes or no for each step. Run as administrator |
| `Windows/Bat/Script 2/FirstRun.bat`, `Main.bat` | Windows | Menus of single tasks. Run as administrator |
| `Windows/Powershell/` | Windows | A checklist script. It has an `exit` near the top that you must remove first |

Run a Linux one like this:

```bash
cd Linux/Debian
sudo bash debian-secure.sh
```

The Windows scripts need extra tools that aren't in this repository.
[Windows/THIRD-PARTY-TOOLS.md](Windows/THIRD-PARTY-TOOLS.md) says where to get each one.

## Tests

`bash Linux/test-hardening.sh` tests `hardening.sh` in a temporary folder and doesn't touch your system.

If you use this, please star the repo and send us a message.
