"""Read-only projection of Flow's public controller report (network.group/1).

There is no separate published group schema. Check the documented report
shape and use the run schema for shared fields. Never align or add readings.
"""

from datetime import datetime
from uuid import UUID

from network.flow_native import validate_part
from network.flow_records import MAX_MBPS, MAX_SECONDS, Run, number


def _require(ok):
    if not ok:
        raise ValueError('Invalid or inconsistent network.group/1 evidence.')


def _uid(value):
    _require(isinstance(value, str) and str(UUID(value)) == value)
    return value


def _participants(values):
    _require(isinstance(values, list) and len(values) <= 4)
    ids = {_uid(value) for value in values}
    _require(len(ids) == len(values))
    return ids


def _clock(value):
    if value is not None:
        validate_part('clock', value)


def _clients(doc, expected, missing):
    clients = doc['clients']
    _require(isinstance(clients, dict) and clients.keys() == expected)
    seen = set()
    for uid, client in clients.items():
        _require(isinstance(client, dict) and all(
            isinstance(client[k], str) and len(client[k]) <= 256 for k in ('name', 'state', 'label')))
        _clock(client['clock'])
        summaries = client['summaries']
        _require(isinstance(summaries, list) and len(summaries) <= 100)
        if uid in missing:
            _require(client['run_id'] is None and not summaries)
        else:
            run_id = _uid(client['run_id'])
            _require(run_id not in seen)
            seen.add(run_id)
        for row in summaries:
            validate_part('metric', row)
        actual = client['actual']
        _require(isinstance(actual, list) and len(actual) <= 100)
        for start in actual:
            if start is not None:
                _require(isinstance(start, str) and len(start) <= 40 and
                         start.endswith(('Z', '+00:00')) and 'T' in start)
                datetime.fromisoformat(start)


def _direction(row, doc, expected, missing):
    _require(isinstance(row, dict) and type(row['partial']) is bool and isinstance(row['reason'], str))
    contributors = _participants(row['contributors'])
    excluded = _participants(row['excluded'])
    _require(excluded <= expected and contributors <= expected - missing - excluded)
    overlap = number(row['overlap_s'], MAX_SECONDS)
    if row['excluded_s'] is not None:
        number(row['excluded_s'], MAX_SECONDS)
    if row['loss_percent'] is not None:
        number(row['loss_percent'], 100)
    for key in ('client_mbps', 'ap_mbps'):
        _require(isinstance(row[key], dict) and len(row[key]) <= 4)
        for rate in row[key].values():
            number(rate, MAX_MBPS)
    _require(row['client_mbps'].keys() == contributors)
    if row['mbps'] is None:
        # On failed alignment, one eligible station may be neither excluded
        # nor contributing. A missing rate is never replaced with zero.
        _require(row['reason'].strip() and row['partial'] and not contributors and
                 not row['ap_mbps'] and not overlap)
        return
    number(row['mbps'], MAX_MBPS)
    _require(len(contributors) >= 2 and contributors | excluded == expected and
             (not excluded or row['partial']) and overlap > 0 and
             number(row['matched'], 60_000, integer=True) > 0)
    for uid in contributors:
        clock = doc['clients'][uid]['clock']
        _require(clock and clock['samples'] and clock['offset_ms'] is not None and
                 clock['uncertainty_ms'] is not None and clock['uncertainty_ms'] <= doc['tolerance_ms'])


def read_group(doc):
    """Preserve producer data. A group has no locally measured legs."""
    try:
        _require(isinstance(doc, dict) and doc['schema'] == 'network.group/1' and
                 doc['source'] in ('live', 'simulated'))
        group_id = _uid(doc['group_id'])
        _uid(doc['experiment_id'])
        expected = _participants(doc['expected'])
        missing = _participants(doc['missing'])
        _require(expected and missing <= expected and _uid(doc['server_id']) not in expected)
        _clock(doc['server_clock'])
        validate_part('config', doc['settings'])
        _clients(doc, expected, missing)
        if doc['planned_controller_utc_s'] is not None:
            number(doc['planned_controller_utc_s'], 253402300799)
        for key in ('baseline_mbps', 'target_mbps'):
            if doc.get(key) is not None:
                number(doc[key], MAX_MBPS)
        warnings = doc['warnings']
        _require(isinstance(warnings, list) and all(isinstance(w, str) for w in warnings))
        directions = doc['directions']
        _require(isinstance(directions, dict) and directions.keys() <= {'upload', 'download'})
        # Flow omits tolerance and directions on a controller alignment error.
        if directions or 'tolerance_ms' in doc:
            number(doc['tolerance_ms'], 100)
        for row in directions.values():
            _direction(row, doc, expected, missing)
        partial = bool(missing or not directions or any(row['partial'] for row in directions.values()))
        notices = ['SIMULATED group evidence.'] if doc['source'] == 'simulated' else []
        return Run(id=group_id, origin='Flow group', protocol='', native=doc,
                   status='partial' if partial else 'completed', warnings=notices + warnings)
    except (KeyError, TypeError, OverflowError) as exc:
        raise ValueError('Incomplete network.group/1 evidence.') from exc


def _display(text):
    return ' '.join(text.split())[:512]


def _measure(value, unit):
    return f'{value:.6g} {unit}' if value is not None else 'unknown'


def _clock_text(clock):
    if not clock:
        return 'clock unknown'
    return (f"clock {_display(clock['method'])}, {clock['samples']} samples, "
            f"offset {_measure(clock['offset_ms'], 'ms')}, "
            f"uncertainty {_measure(clock['uncertainty_ms'], 'ms')}")


def group_text(doc):
    """Display only the evidence supplied by the producer, after read_group."""
    lines = [
        f"Flow group {doc['group_id']}  ·  {doc['source'].upper()}  ·  read-only",
        f"Experiment {doc['experiment_id']}",
        f"Server {doc['server_id']}  ·  {_clock_text(doc['server_clock'])}",
        f"Timing tolerance {_measure(doc.get('tolerance_ms'), 'ms')}",
        f"Clients expected {len(doc['expected'])}  ·  missing {len(doc['missing'])}",
    ]
    for uid in doc['expected']:
        client = doc['clients'][uid]
        state = 'Missing' if uid in doc['missing'] else _display(client['state'])
        lines += ['', f"{_display(client['name'])} ({uid})  ·  {state}",
                  f"Run {client['run_id'] or 'unavailable'}  ·  {_clock_text(client['clock'])}"]
        if client['label']:
            lines.append(f"Manual label {_display(client['label'])}")
        for row in client['summaries']:
            role = 'sender estimate' if row['role'] == 'sender' else 'receiver'
            lines.append(f"{row['direction'].title()} {role}  ·  {_measure(row['mbps'], 'Mbps')}"
                         f"  ·  {row['bytes']} bytes over {_measure(row['seconds'], 's')}")
    if not doc['directions']:
        lines.append('\nCombined throughput unavailable')
    for direction, row in doc['directions'].items():
        lines.append(f"\n{direction.title()}  ·  {'partial' if row['partial'] else 'complete'}")
        if row['mbps'] is None:
            lines.append('Combined throughput unavailable')
        else:
            lines.append(f"Combined throughput {_measure(row['mbps'], 'Mbps')} (supplied by Flow)")
        if row['reason']:
            lines.append(_display(row['reason']))
        lines.append(f"Matched {_measure(row['overlap_s'], 's')}  ·  "
                     f"excluded {_measure(row['excluded_s'], 's')}")
        for uid in row['contributors']:
            lines.append(f"Contributor {uid}  ·  {_measure(row['client_mbps'][uid], 'Mbps')}")
        if row['excluded']:
            lines.append(f"Excluded clients {', '.join(row['excluded'])}")
        if row['loss_percent'] is not None:
            lines.append(f"Receiver loss {_measure(row['loss_percent'], '%')}")
    lines.extend(f"Warning  ·  {_display(warning)}" for warning in doc['warnings'])
    return '\n'.join(lines)
