# PiNT Desktop 2.1.0

## PiNT Listener

- **ARP only** remains the default. Select one adapter and choose **ARP +
  visible traffic** before starting to monitor the frames it receives.
  Switch between ARP details and traffic summaries during the same run.
- Compare stacked packets/s and bits/s graphs for broadcast, multicast
  and other traffic. Review packet shares, changes from a quiet baseline
  and the busiest observed source MACs and protocol labels.
- Adjust rates, packet share, minimum packet count and duration for
  suspected broadcast and multicast storms. Check the triggering sample,
  sources and recovery. An alert requires sustained evidence across
  at least two complete intervals.
- Distinguish local drops, unknown counters, timing gaps and lower bounds.
  Missing evidence cannot confirm a new incident or clear an existing one.
- Stop to preview an optional redacted CSV with consistent aliases across
  ARP and traffic. The observations stay out of session exports.
- Both new Listener modules are included in the Windows build manifest.
  The offline regression runner includes synthetic traffic fixtures.

See the [Listener guide](listener.md) for the default limits and an example.

## Verification limits

Checks used synthetic frames, offline filters and simulated adapters.
An isolated Mac window exercised the real Listener navigation and controls
with a fake worker. Live capture in the packages, physical switches and real
adapter changes have not been tested. The Listener controls have not been
tried on Windows. Opening PiNT Terminal from PiNT Desktop has not been tried on a Windows PC.

The starting thresholds have only been checked with synthetic data. Adjust
them to suit your port and normal workload. Listener measures what reaches
one adapter. High traffic alone cannot establish a storm, network utilisation
or a switching loop.
