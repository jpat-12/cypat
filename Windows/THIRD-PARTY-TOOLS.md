# Third-party Windows tools

The Windows scripts call some Microsoft and third-party tools. They are not kept in
this repo (licensing, size, and so nobody runs an unverified binary). Download each one
from its publisher and put it where the script expects it before running.

| Tool | Put it at | Get it from |
|---|---|---|
| LGPO.exe | `Windows/Bat/Script 1/LGPO.exe` | Microsoft Security Compliance Toolkit |
| ntrights.exe | `Windows/Bat/Script 2/resources/ntrights.exe` | Windows Server 2003 Resource Kit Tools (old; newer Windows can use `secedit` or Group Policy instead) |
| Dism.exe and the `Dism\` folder | `Windows/Bat/Script 2/resources/` | Already in Windows as `C:\Windows\System32\Dism.exe` |
| msert.exe | `Windows/Bat/Script 2/resources/msert.exe` | Microsoft Safety Scanner |
| wscc.exe | `Windows/Bat/Script 2/resources/WSCC/wscc.exe` | WSCC (Windows System Control Center) |
| SimpleDNSCrypt.msi | `Windows/Bat/Script 2/installers/` | Simple DNSCrypt project releases |
| EMET Setup.msi | `Windows/Bat/Script 2/installers/` | No longer supported by Microsoft; Windows 10+ has Exploit Protection built in |

Check each download's signature or published hash before you run it.
