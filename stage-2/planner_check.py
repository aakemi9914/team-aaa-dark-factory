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
    frozen = {f['deployment_id'] for f in store.all('SELECT * FROM freezes')
              if f['from_day'] <= day <= f['until_day']}
    for deployment in store.all('SELECT * FROM deployments'):
        if deployment['deployment_id'] in frozen or day % 7 not in json.loads(deployment['windows']):
            continue
        name, criticality = deployment['deployment_id'], deployment['criticality']
        for installed in store.all('SELECT * FROM packages WHERE deployment_id=?', (name,)):
            eco, package, current = installed['ecosystem'], installed['package'], installed['version']
            exposures = {e['advisory_id']: criticality * advisories[e['advisory_id']]['severity'] *
                         (10 if advisories[e['advisory_id']]['exploited_day'] is not None and advisories[e['advisory_id']]['exploited_day'] <= day else 1) *
                         (5 if day > e['fix_by'] else 1)
                         for e in store.all('SELECT * FROM exposures WHERE deployment_id=?', (name,))
                         if advisories[e['advisory_id']]['ecosystem'] == eco and advisories[e['advisory_id']]['package'] == package}
            best, options = None, []
            released = store.all('''SELECT version FROM releases r WHERE ecosystem=? AND package=? AND day<=?
                AND NOT EXISTS (SELECT 1 FROM yanks y WHERE y.ecosystem=r.ecosystem AND y.package=r.package
                AND y.vkey=r.vkey AND y.day<=?)''', (eco, package, day, day))
            for target in sorted((r['version'] for r in released), key=lambda v: ver(v, eco)):
                if ver(target, eco) <= ver(current, eco):
                    continue
                closed = [weight for aid, weight in exposures.items() if not affected(target, advisories[aid]['ranges'], eco)]
                if not closed:
                    continue
                introduced = sum(criticality * a['severity'] * (10 if a['exploited_day'] is not None and a['exploited_day'] <= day else 1)
                                 for aid, a in advisories.items() if a['ecosystem'] == eco and a['package'] == package and aid not in exposures and affected(target, a['ranges'], eco))
                score = (sum(closed) - introduced, sum(closed), len(closed))
                options.append((score, target))
                if best is None or score > best[0]:
                    best = score, target
            if best:
                candidates.append((best[0], name, eco, package, best[1], options))
    candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2], c[3]))
    upgrades, used = [], set()
    for _, d, eco, p, v, options in candidates:
        selected = None
        for _, target in options:
            slot = (d, eco, p, target) if eco == 'plain' else (eco, p, target)
            if slot in used or len(used) < slots:
                selected = target
                used.add(slot)
                break
        if selected is not None:
            upgrades.append({'deployment_id': d, 'ecosystem': eco, 'package': p, 'version': selected})
    return upgrades


def main():
    rng = random.Random(481516)
    with tempfile.TemporaryDirectory(prefix='exposure-planner-') as directory:
        store = Store(str(Path(directory) / 'state.sqlite3'))
        reset = {'teams': [{'team_id': 't', 'token': 't'}], 'feed_token': 'f', 'scanner_token': 's', 'ops_token': 'o',
                 'deployments': [{'deployment_id': f'd{i}', 'team_id': 't', 'criticality': i + 1, 'windows': [i, 6]} for i in range(5)]}
        for iteration in range(120):
            store.reset(reset)
            for eco in ('plain', 'wren', 'heron', 'crane'):
                for package in ('p', 'q'):
                    for v in range(20):
                        version = f'1.{v}.0'
                        if eco == 'heron':
                            version = f'1.{v}'
                        elif eco == 'crane':
                            version = f'1.{v}'
                        store.execute('INSERT INTO releases VALUES (?,?,?,?,0)',
                                      (eco, package, version, __import__('service').version(version, eco)))
                    for aid in range(20):
                        intervals = []
                        for _ in range(rng.randint(1, 10)):
                            start, end = sorted(rng.sample(range(-1, 22), 2))
                            def version_at(v):
                                text = f'1.{v}.0'
                                return f'1.{v}' if eco in ('heron', 'crane') else text
                            intervals.append({'introduced': None if start < 0 else version_at(start),
                                              'fixed': None if end == 21 else version_at(end)})
                        store.execute('INSERT INTO advisories VALUES (?,?,?,?,?,?,0,?)',
                                      (eco + package + str(aid), eco, package, dumps(intervals), rng.choice([0, 1, 39, 70, 95]), 100, rng.choice([None, 0])))
            for dep in reset['deployments']:
                for eco in ('plain', 'wren', 'heron', 'crane'):
                    for package in ('p', 'q'):
                        version = f'1.{rng.randrange(20)}.0'
                        if eco in ('heron', 'crane'):
                            version = version[:-2]
                        store.execute('INSERT INTO packages VALUES (?,?,?,?,?)',
                                      (dep['deployment_id'], eco, package, version, __import__('service').version(version, eco)))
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
