# PiNT Desktop 2.0.7

**Draft. Publish after PiNT Terminal 0.7.6 is available to download.**

## SSH and Telnet from Port ID

Select **SSH** or **Telnet** on an identified switch to open PiNT Terminal.
Version 0.7.6 or later fills in the protocol and management address, including
IPv6 addresses with an interface scope of up to 64 characters. You choose when to connect.

- Desktop opens an older recognised copy without arguments and copies the
  address for you to paste. It does the same if it cannot read the version.
- Windows users should run the packaged PiNT Terminal once after installing
  or moving it. Older Windows copies did not save their location.
- If Terminal is missing, Desktop opens the download page. A second button
  in Port ID lets you use macOS Terminal, PuTTY or a Windows client even
  without internet access. Desktop remembers the choice for SSH and Telnet.
  Change it under **Settings → SSH and Telnet**.
- Intel Macs and Macs running macOS before 15.4 keep using macOS Terminal.
  System Telnet still needs a separate client.

Desktop checks the switch address before starting a client. It keeps its own
packaged libraries separate and does not pass Windows administrator rights
to the terminal. If a standard user session cannot be verified, reopen
Desktop without administrator rights.

A [sample Port ID page](../README.md#try-port-id-without-a-switch) in the
source tree lets you try all four cases without connecting to a switch.
