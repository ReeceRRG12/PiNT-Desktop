# PiNT Desktop 2.0.2

This maintenance release updates the libraries that protect update downloads and PiNT Flow connections on Windows, Apple Silicon and Intel Macs. It also clears the OpenSSL warning that could appear when opening the Intel build.

## What changed

- Desktop now ships with Python 3.14.11, Tk 9.0.5 and OpenSSL 3.5.10 LTS. Python’s TLS library and the separate copy of OpenSSL used by Flow’s certificate library now use the same version on all three platforms.
- The packaged app disables the optional legacy provider before loading cryptography. PiNT does not need those older algorithms. No system OpenSSL changes or additional downloads are required.
- Release builds check both OpenSSL versions inside the finished app. They stop on unexpected versions, old patches or an expired support window. They also check that the legacy provider stays off, the updater can load its trusted certificates and Flow can create a TLS 1.3 server context offline.
- The build uses a verified OpenSSL source archive, pins the packaging tools and includes the OpenSSL licence with the app and in the downloadable notices.

## Updating

From 1.8.0 Beta 1 onwards, choose **About PiNT → Check for updates**. On 1.7.1 or earlier, download manually once. Export any results you need and quit PiNT before replacing the app. Your preferences are kept.

On Windows, replace the EXE. On Mac, open the DMG for Apple Silicon or Intel and drag PiNT to Applications. The in-app updater uses a ZIP of the same Mac app. The Windows build is unsigned. The Mac builds are ad hoc signed and have not been notarised by Apple.

## Checks

Seven new regression tests cover the release checks and startup setting. The [build guide](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v2.0.2/README.md#test-and-build) explains how to run them and check a finished package. The offline checks do not require a live Flow server or an AV network.
