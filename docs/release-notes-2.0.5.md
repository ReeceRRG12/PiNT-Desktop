# PiNT Desktop 2.0.5

## LAN speed tests

- Desktop now includes **PiNT Flow 0.6.7**. A faulty or hostile server could keep a native test open past its time limit, even after you pressed **Stop**. Flow now closes the connection if a TLS read stays blocked after Stop or timeout.
- Desktop uses Flow’s timing check for each direction. It accepts valid results when the last data arrives up to three seconds after the planned finish. For example, if the last data from a 10-second upload arrives after 12.5 seconds, Desktop keeps the result and uses all 12.5 seconds to calculate the rate.

Test only with a computer you control. The native IP test encrypts traffic but cannot verify the server’s identity. You can still import Flow 0.4 results. The wire protocol and iPerf3 are unchanged.

## Verification

Offline tests cover Stop and timeout with a stalled peer, the timing limits on slow links and AV examples. They use a fake socket or data in memory. A test between two computers remains unverified.

The [library notice](https://github.com/ReeceRRG12/PiNT-Desktop/blob/v2.0.5/THIRD_PARTY.md#native-flow-library) records the exact Flow source commit and wheel checksum.
