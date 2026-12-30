# PiNT Desktop 2.1.2

This release fixes one fault in how PiNT Flow stops iPerf3 on a Mac.
Nothing else has changed since 2.1.1.

## PiNT Flow

- Stopping an iPerf3 test on a Mac no longer lists it as failed. When iPerf3
  closed just before PiNT forced it to stop, macOS refused the request and
  PiNT reported that refusal instead of *cancelled*. The test itself did stop.
- Keep the real result wherever else PiNT uses the same step: a test that
  times out, a temporary server that you stop or that expires, and an AV
  video path step that ends early.

The fault dates from 1.8.0 Beta 1 for iPerf3 and 2.0.4 for AV video path.
Windows stops iPerf3 another way and was not affected.

## Verification limits

Offline tests used stand-in processes and a small finished program that
gets the same refusal from macOS. The build checks also stop a real iPerf3
test on each build computer. Flow was not run between two computers for
this release.
