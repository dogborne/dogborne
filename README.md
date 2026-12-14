- 👋 Hi, I’m @dogborne
- 👀 I’m interested in Cybersecurity and helping schools in New Zealand to secure their systems
- 🌱 I’m currently learning how git works and how to create a blog site using markdown
- 💞️ I’m looking to collaborate on security guidance, security configuration as code. 
- 📫 How to reach me https://www.linkedin.com/in/davidogborne/ 

<!---
dogborne/dogborne is a ✨ special ✨ repository because its `README.md` (this file) appears on your GitHub profile.
You can click the Preview link to take a look at your changes.
--->

## PowerShell utilities

[`Get-GsaLaunchEvidence.ps1`](scripts/Get-GsaLaunchEvidence.ps1) is a read-only
Windows check for Global Secure Access diagnostics that fail to launch. It
reports client executables and signatures, matching processes, and recent
AppLocker, Code Integrity and application-crash events. The JSON report is
saved to the current user's temporary directory by default.

The script can be uploaded to Intune as a Windows platform script and assigned
to an appropriate test-device group. Use system context where event-log access
requires it. Intune delivery does not automatically override AppLocker or
App Control for Business; verify the applicable execution policy and the
device run result. The script does not launch software, change security
settings, upload reports or collect authentication tokens. Review reports
before sharing them: they can contain local device names and file paths.
