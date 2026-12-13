# Mea Companion for Windows

**[Download MeaCompanion.exe](https://github.com/Aleksei-Melnik/MeaCompanion-Releases/releases/latest/download/MeaCompanion.exe)**

[All releases and changes](https://github.com/Aleksei-Melnik/MeaCompanion-Releases/releases)

Run the single EXE. No ZIP extraction or separate .NET installation is needed.
Windows10 2004 or newer, x64, and Microsoft Edge WebView2 Runtime are required.

## Updating an older installation

If you installed version0.2.0 or earlier, quit Mea Companion through its tray menu
before running the new EXE. This one-time installation changes the update channel
from private development releases to these public downloads. Chats, settings and
encrypted API keys remain in your existing Windows user profile.

Version0.2.1 and later check this public channel without a GitHub account. Use
**Settings → General → Updates** to check, download and install; automatic download
is optional. Installation waits for conversations and tasks to finish.

Each release includes the standalone EXE, bootstrap/update archives, a manifest and
an RSA-PSS/SHA-256 signature. The app checks the signature and individual file hashes.
Personal provider API keys stay on your computer and are not included in releases.

The application source is maintained separately in a private repository. This public
repository contains download information and the generic release publisher only.
GitHub's automatically generated “Source code” archives describe this download
repository; they do not contain the application source. Download **MeaCompanion.exe**.
