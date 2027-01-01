# PiNT Desktop 2.1.3

This packaging update adds Apple Developer ID signing and notarisation for
both Apple Silicon and Intel. The app in each updater ZIP has the same signature
and stapled ticket as the app in the corresponding DMG. Each DMG is also
signed, notarised and stapled. The Windows x64 EXE remains unsigned. No
application features or capture permissions have changed.

## Updating

Export any results you need before quitting PiNT. In 1.8.0 Beta 1 or later,
choose **About PiNT → Check for updates** to download the new package.
Installation is manual. On Mac, extract the ZIP or open the DMG for your
processor and copy PiNT.app to Applications. On Windows use the new EXE.
Earlier releases and their checksums remain unchanged.

## Verification limits

The earlier Apple Silicon pilot opened from the DMG and from a copied app.
Those observations apply to the pilot only. Physical Intel testing, manual
ZIP launch and preference persistence remain deferred. The pilot did not
exercise discovery of a new public release. This update makes no new
physical network testing claims.
