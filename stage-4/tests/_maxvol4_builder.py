import json, sys, time, random
sys.path.insert(0, '/root/band-work/result-ds/stage-4')
from exposure.state import StateStore
from exposure.api import dispatch
from exposure.errors import ApiError

class FastStore(StateStore):
    def _append_journal_entry(self, entry):
        pass

def make_call(store):
    def call(method, path, token=None, key=None, body=None, query=''):
        headers = {}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        if key is not None:
            headers['Idempotency-Key'] = key
        data = None if body is None else json.dumps(body).encode('utf-8')
        status, out = dispatch(store, method, path, query, headers, data)
        if status not in (200, 201, 204):
            raise AssertionError((path, status, out[:200]))
        return out
    return call

def main(out_path, data_dir):
    random.seed(12345)
    store = FastStore(data_dir)
    call = make_call(store)
    teams = [{'team_id': f't{i}', 'token': f'tt{i}'} for i in range(20)]
    deployments = [
        {'deployment_id': f'd{i:03d}', 'team_id': f't{i % 20}',
         'criticality': 1 + (i % 5), 'windows': [0,1,2,3,4,5,6]}
        for i in range(300)
    ]
    team_tokens = {t['team_id']: t['token'] for t in teams}
    call('POST', '/_test/reset', body={
        'teams': teams, 'deployments': deployments,
        'feed_token': 'feed', 'scanner_token': 'scan', 'ops_token': 'ops',
    })
    packages = [f'pkg{i:03d}' for i in range(100)]
    versions = ['1.0.0'] + [f'2.{j}.0' for j in range(29)]
    for pi, package in enumerate(packages):
        for j, version in enumerate(versions):
            call('POST', '/releases', 'feed', f'r-{pi}-{j}',
                 {'package': package, 'version': version, 'day': 0})
    severities = [90, 80, 70, 60, 50, 40]
    for pi, package in enumerate(packages):
        for k in range(6):
            call('POST', '/advisories', 'feed', f'a-{pi}-{k}', {
                'advisory_id': f'A{pi:03d}-{k}', 'package': package,
                'ranges': [{'introduced': '1.0.0', 'fixed': '2.0.0'}],
                'severity': severities[k], 'likelihood': 100, 'day': 0,
            })
    for i in range(300):
        chosen = list(dict.fromkeys(packages[(i * 3 + j) % 100] for j in range(30)))
        call('POST', f'/deployments/d{i:03d}/scans', 'scan', f's-{i}', {
            'day': 0,
            'packages': [{'package': package, 'version': '1.0.0'} for package in chosen],
        })
    # Plan day 0.
    call('POST', '/plans', 'ops', 'plan-0', {'day': 0, 'slots': 4})
    # Amendments day 10 on 100 advisories.
    for i in range(50):
        call('POST', f'/advisories/A{i:03d}-0/amendments', 'feed', f'am-{i}', {
            'day': 10, 'severity': 55 + (i % 40),
        })
    # Late scans on day 5 accepted after day-10 amendments (within 14 days).
    for i in range(50):
        dep = f'd{i:03d}'
        pkgs = [{'package': p['package'], 'version': '2.0.0'}
                for p in store.state['deployments'][dep]['packages'][:2]]
        call('POST', f'/deployments/{dep}/scans', 'scan', f'late-{i}', {
            'day': 5, 'packages': pkgs,
        })
    # Plan day 10.
    call('POST', '/plans', 'ops', 'plan-10', {'day': 10, 'slots': 4})
    # Withdraw advisory A{100..149}-1 day 20.
    for i in range(20, 40):
        call('POST', f'/advisories/A{i:03d}-1/withdrawal', 'feed', f'wd-{i}', {'day': 20})
    # Exploits day 25 (some since 5).
    for i in range(0, 20):
        call('POST', f'/advisories/A{i:03d}-2/exploited', 'feed', f'ex-{i}', {
            'day': 25, 'since': 5 if i % 2 == 0 else 25,
        })
    # Plan day 25.
    call('POST', '/plans', 'ops', 'plan-25', {'day': 25, 'slots': 4})
    # Acceptances day 30 for 200 open exposures, all until 100.
    keys = sorted(store.state['exposures'].keys())[:100]
    for i, key in enumerate(keys):
        dep, aid = key.split('/')
        token = team_tokens[store.state['deployments'][dep]['team_id']]
        call('POST', '/acceptances', token, f'acc-{i}', {
            'deployment_id': dep, 'advisory_id': aid, 'until': 100, 'day': 30,
        })
    # Changes day 35 on 100 deployments.
    for i in range(50):
        call('POST', f'/deployments/d{i:03d}/changes', 'ops', f'ch-{i}', {
            'day': 35, 'criticality': 1 + ((i + 2) % 5),
        })
    call('POST', '/plans', 'ops', 'plan-35', {'day': 35, 'slots': 4})
    # Yanks day 36 on 100 release versions (top 2.29.0).
    for pi, package in enumerate(packages[:50]):
        call('POST', '/yanks', 'feed', f'y-{pi}', {
            'package': package, 'version': '2.28.0', 'day': 36,
        })
    # Freezes day 37 on 50 deployments until 37.
    for i in range(20):
        call('POST', '/freezes', 'ops', f'fz-{i}', {
            'deployment_id': f'd{i:03d}', 'from': 37, 'until': 37, 'day': 37,
        })
    call('POST', '/plans', 'ops', 'plan-37', {'day': 37, 'slots': 4})
    # Remaining sparse plans through day 179 (highest day 179).
    for day in (38, 40, 50, 60, 80, 100, 120, 150, 179):
        call('POST', '/plans', 'ops', f'plan-{day}', {'day': day, 'slots': 4})
    with open(out_path, 'wb') as handle:
        handle.write(store.export_bytes())
    print('generated', len(store.export_bytes()), 'highest', store.state['highest_day'],
          'exposures', len(store.state['exposures']), 'acceptances', len(store.state['acceptances']),
          'amendments', len(store.state['amendments']), 'withdrawals', len(store.state['withdrawals']))

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
