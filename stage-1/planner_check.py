#!/usr/bin/env python3
"""Seeded differential check of interval scoring against exhaustive policy scoring."""
import json
import random
import tempfile
from pathlib import Path
from service import Store, affected, dumps, ver


def exhaustive(store, day, slots):
    candidates = []
    advisories = {a['advisory_id']: a for a in store.all('SELECT * FROM advisories')}
    for deployment in store.all('SELECT * FROM deployments'):
        if day % 7 not in json.loads(deployment['windows']):
            continue
        name, criticality = deployment['deployment_id'], deployment['criticality']
        for installed in store.all('SELECT * FROM packages WHERE deployment_id=?', (name,)):
            package, current = installed['package'], installed['version']
            exposures = {e['advisory_id']: criticality * advisories[e['advisory_id']]['severity'] *
                         (10 if advisories[e['advisory_id']]['exploited_day'] is not None else 1) *
                         (5 if day > e['fix_by'] else 1)
                         for e in store.all('SELECT * FROM exposures WHERE deployment_id=?', (name,))
                         if advisories[e['advisory_id']]['package'] == package}
            best = None
            for target in sorted((r['version'] for r in store.all('SELECT * FROM releases WHERE package=?', (package,))), key=ver):
                if ver(target) <= ver(current):
                    continue
                closed = [weight for aid, weight in exposures.items() if not affected(target, advisories[aid]['ranges'])]
                if not closed:
                    continue
                introduced = sum(criticality * a['severity'] * (10 if a['exploited_day'] is not None else 1)
                                 for aid, a in advisories.items() if a['package'] == package and aid not in exposures and affected(target, a['ranges']))
                score = (sum(closed) - introduced, sum(closed), len(closed))
                if best is None or score > best[0]:
                    best = score, target
            if best:
                candidates.append((best[0], name, package, best[1]))
    candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2]))
    return [{'deployment_id': d, 'package': p, 'version': v} for _, d, p, v in candidates[:slots]]


def main():
    rng = random.Random(481516)
    with tempfile.TemporaryDirectory(prefix='exposure-planner-') as directory:
        store = Store(str(Path(directory) / 'state.sqlite3'))
        reset = {'teams': [{'team_id': 't', 'token': 't'}], 'feed_token': 'f', 'scanner_token': 's', 'ops_token': 'o',
                 'deployments': [{'deployment_id': f'd{i}', 'team_id': 't', 'criticality': i + 1, 'windows': [i, 6]} for i in range(5)]}
        for iteration in range(120):
            store.reset(reset)
            for package in ('p', 'q'):
                for v in range(20):
                    store.execute('INSERT INTO releases VALUES (?,?,0)', (package, f'1.{v}.0'))
                for aid in range(20):
                    intervals = []
                    for _ in range(rng.randint(1, 10)):
                        start, end = sorted(rng.sample(range(-1, 22), 2))
                        intervals.append({'introduced': None if start < 0 else f'1.{start}.0',
                                          'fixed': None if end == 21 else f'1.{end}.0'})
                    store.execute('INSERT INTO advisories VALUES (?,?,?,?,?,0,?)',
                                  (package + str(aid), package, dumps(intervals), rng.choice([0, 1, 39, 70, 95]), 100, rng.choice([None, 0])))
            for dep in reset['deployments']:
                for package in ('p', 'q'):
                    store.execute('INSERT INTO packages VALUES (?,?,?)', (dep['deployment_id'], package, f'1.{rng.randrange(20)}.0'))
                for a in store.all('SELECT * FROM advisories'):
                    store.reconcile(dep['deployment_id'], a, rng.choice([0, 20, 100]))
            for day in (0, 31, 181, 10 ** 30):
                slots = rng.choice([0, 1, 5, 1000])
                expected = exhaustive(store, day, slots)
                actual = store.plan(day, slots)
                assert actual == expected, (iteration, day, slots, expected, actual)
        store.db.close()
    print('PASS: 480 seeded exhaustive-policy comparisons, overlapping/disjoint/unbounded ranges, introduced risk, zero severity, windows, numeric targets and huge-day overdue scoring')


if __name__ == '__main__':
    main()
