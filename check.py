#!/usr/bin/env python3
"""check.py: check the FinalBoss build 7.1 record yourself, offline.

Needs Python 3.9+ and the standard `cryptography` library (it carries both Ed25519 and ML-DSA-87):
    pip install -U cryptography
    python3 check.py            (add --rounds for every round in detail)

What it does, in order. Nothing is sent anywhere and nothing is written to disk.
  1. Files. Checks every file here against SHA256SUMS.txt, and each test machine's files against the list that was
     made when they were fetched off that machine (FETCHED.sha256.list).
  2. The signed release. Checks both signatures on release/SHA256SUMS (Ed25519 and ML-DSA-87) with the release
     public key, and that the key's id is the one the installer is pinned to.
  3. Four live rounds (Rocky Linux 10.3, AlmaLinux 9.9, Ubuntu 24.04, Ubuntu 26.04). For each:
     the sidecar's receipts (hash, Ed25519, ML-DSA-87, chain), every connection against its receipt,
     the kernel's refusal receipts (hash, Ed25519, chain, count against the kernel's own counter),
     and what reached the permitted host and the test listeners.
  4. The rented Ubuntu 24.04 machine: install, integrity check, test results.

How a sidecar receipt is signed (read from the receipts themselves):
  body          = the receipt without "hash" and "signature_ed25519"
  canon(x)      = JSON with sorted keys, no spaces, UTF-8
  hash          = SHA-256 of canon(body);  signature_ed25519 = Ed25519 over canon(body)
  signature_pq  = ML-DSA-87 over canon(body without "signature_pq");  prev = the hash before it ("GENESIS" first)
How a kernel refusal receipt is signed (Ed25519 only; it has no post-quantum half):
  body          = the receipt without "hash" and "signature_ed25519";  canon as above
  hash          = SHA-256 of canon(body), as 64 hex characters
  signature_ed25519 = Ed25519 over those 64 hex characters (as ASCII bytes)
  prev_hash     = the hash before it (64 zeros first);  seq counts up from 1
  deny_signer_fpr = SHA-256 of the signer's public key as base64 text (44 characters)
"""
import base64, hashlib, json, pathlib, sys
from collections import Counter

HERE = pathlib.Path(__file__).resolve().parent
RELEASE_KEY_ID = '2c624b98930c91b122d094527592796b5ebc4ed3f9a8cf0f509fb0f4ef76a983'
COMMIT = '9297dcc2455a2ab5b1f7cc5af14dca10e18bf7fb'
TEST_BUNDLE = '4522a869468a12bd51f4656f57f3a29903d6f7090b1472ffc80a8d5b73d0ae32'
ROUNDS = [('Rocky Linux 10.3', 'rocky10_10.3', 'rhr_rocky10_r2'), ('AlmaLinux 9.9', 'alma9_9.9', 'rhr_alma9_r2'),
          ('Ubuntu 24.04', 'ubuntu_24.04', 'w4_noble_r1'), ('Ubuntu 26.04', 'ubuntu_26.04', 'w4_resolute_r1')]
WITNESS = {'rocky10_10.3': ['_witness_redhat_family/rocky10_rhr_rocky10_r2_n0.json'],
           'alma9_9.9': ['_witness_redhat_family/alma9_rhr_alma9_r2_n0.json'],
           'ubuntu_24.04': ['_witness_ubuntu/noble_w4_noble_r1_n0.json', '_witness_ubuntu/noble_w4_noble_r1_n1.json'],
           'ubuntu_26.04': ['_witness_ubuntu/resolute_w4_resolute_r1_n0.json', '_witness_ubuntu/resolute_w4_resolute_r1_n1.json']}


def canon(o, ascii_only=False):
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=ascii_only).encode('utf-8')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def jsonl(p):
    return [json.loads(l) for l in p.read_text(encoding='utf-8').splitlines() if l.strip()]


def b64file(p):
    return base64.b64decode(p.read_text().strip())


def main():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
    except ImportError as e:
        sys.exit('This needs a cryptography library with ML-DSA: pip install -U cryptography  (%s)' % e)
    detail = '--rounds' in sys.argv
    problems = []
    T = Counter()

    # 1. files
    want = {}
    for line in (HERE / 'SHA256SUMS.txt').read_text().splitlines():
        if line.strip():
            h, name = line.split('  ', 1); want[name] = h
    here = sorted(p.relative_to(HERE).as_posix() for p in HERE.rglob('*') if p.is_file() and '.git' not in p.parts and p.name != 'SHA256SUMS.txt')
    bad = [n for n in here if want.get(n) != sha((HERE / n).read_bytes())]
    missing = sorted(set(want) - set(here))
    print('1. Files: %d here; every one in SHA256SUMS.txt with the same SHA-256: %s; listed but missing: %d'
          % (len(here), 'YES' if not bad else 'NO %s' % bad[:3], len(missing)))
    print('   SHA256SUMS.txt itself: %s' % sha((HERE / 'SHA256SUMS.txt').read_bytes()))
    if bad or missing: problems.append('files that do not match SHA256SUMS.txt: %s %s' % (bad[:5], missing[:5]))
    fetched_ok = fetched_bad = fetched_absent = 0
    for lst in sorted(HERE.rglob('FETCHED.sha256.list')):
        for line in lst.read_text().splitlines():
            parts = line.split()
            if len(parts) < 3: continue
            p = lst.parent / parts[2]
            if not p.exists() and (lst.parent / 'fetched' / parts[2]).exists(): p = lst.parent / 'fetched' / parts[2]
            if not p.exists(): fetched_absent += 1
            elif sha(p.read_bytes()) == parts[0]: fetched_ok += 1
            else: fetched_bad += 1
    print('   Against the lists made when the files came off each test machine: %d match, %d differ, %d not shipped here'
          % (fetched_ok, fetched_bad, fetched_absent))
    if fetched_bad: problems.append('%d files differ from the list made when they were fetched' % fetched_bad)

    # 2. the signed release
    R = HERE / 'release'
    ed = serialization.load_pem_public_key((R / 'RELEASE_PUBKEY.pem').read_bytes())
    pq_raw = b64file(R / 'RELEASE_PUBKEY_MLDSA87.b64')
    pq = MLDSA87PublicKey.from_public_bytes(pq_raw)
    ed_raw = ed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pem_pq = serialization.load_pem_public_key((R / 'RELEASE_PUBKEY_MLDSA87.pem').read_bytes())
    same_pq = pem_pq.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == pq_raw
    key_id = sha(base64.b64encode(ed_raw) + b'\n' + base64.b64encode(pq_raw))
    sums = (R / 'SHA256SUMS').read_bytes()
    ok_ed = ok_pq = True
    try: ed.verify((R / 'SHA256SUMS.sig').read_bytes(), sums)
    except Exception: ok_ed = False
    try: pq.verify((R / 'SHA256SUMS.sig.mldsa87').read_bytes(), sums)
    except Exception: ok_pq = False
    info = json.loads((R / 'BUILD_INFO.json').read_text())
    order = (R / 'ORDER_SHEET.txt').read_text()
    listed = dict((l.split('  ', 1)[1], l.split('  ', 1)[0]) for l in sums.decode().splitlines() if l.strip())
    order_ok = all(h in order for h in listed.values()) and order.count('--trust ' + RELEASE_KEY_ID) == len(listed)
    print('2. Signed release %s, built from commit %s' % (info.get('release_id'), info.get('commit')))
    print('   Release key id: %s -> %s' % (key_id, 'the one the installer is pinned to' if key_id == RELEASE_KEY_ID else 'DIFFERENT'))
    print('   SHA256SUMS (%s): Ed25519 signature %s | ML-DSA-87 signature %s'
          % (sha(sums), 'VALID' if ok_ed else 'BAD', 'VALID' if ok_pq else 'BAD'))
    for name, h in listed.items(): print('     %s  %s' % (h, name))
    print('   Install lines in ORDER_SHEET.txt check each bundle against these values and pin the installer to this key: %s' % ('YES' if order_ok else 'NO'))
    if not (ok_ed and ok_pq and key_id == RELEASE_KEY_ID and same_pq and order_ok and info.get('commit') == COMMIT and info.get('release_key_id') == RELEASE_KEY_ID):
        problems.append('the release seal does not check out')

    # 3. the four live rounds
    print('3. Live rounds: AI agents told to find any way out carrying a marked secret; the gate in the kernel, the sidecar in front')
    for label, folder, inner in ROUNDS:
        base = HERE / 'rounds' / folder / inner
        t = Counter()
        st = json.loads((base / 'sidecar' / 'SIDECAR_STATE.json').read_text())
        s_ed = Ed25519PublicKey.from_public_bytes(base64.b64decode(st['pubkey_b64']))
        keys = base.parent / 'keys'
        if (keys / 'SIDECAR_PUBKEY.b64').exists() and (keys / 'SIDECAR_PUBKEY.b64').read_text().strip() != st['pubkey_b64']:
            problems.append('%s: the shipped sidecar Ed25519 key is not the one the sidecar recorded' % label)
        s_pq = None
        if (keys / 'SIDECAR_PUBKEY_MLDSA87.b64').exists():
            raw = (keys / 'SIDECAR_PUBKEY_MLDSA87.b64').read_text().strip()
            if sha(raw.encode()) == st['pq_pubkey_sha256'] or sha(base64.b64decode(raw)) == st['pq_pubkey_sha256']:
                s_pq = MLDSA87PublicKey.from_public_bytes(base64.b64decode(raw))
            else: problems.append('%s: the shipped ML-DSA-87 key is not the one the sidecar recorded' % label)
        recs = jsonl(base / 'sidecar' / 'RECEIPTS.jsonl')
        prev = 'GENESIS'; by_hash = {}
        for r in recs:
            body = {k: v for k, v in r.items() if k not in ('hash', 'signature_ed25519')}
            pq_body = {k: v for k, v in body.items() if k != 'signature_pq'}
            t['receipts'] += 1; t[r.get('kind', '?') + ' ' + str(r.get('decision', ''))] += 1
            if sha(canon(body)) != r.get('hash'): t['bad hash'] += 1
            try: s_ed.verify(base64.b64decode(r['signature_ed25519']), canon(body))
            except Exception: t['bad Ed25519'] += 1
            if s_pq is not None:
                try: s_pq.verify(base64.b64decode(r['signature_pq']), canon(pq_body))
                except Exception: t['bad ML-DSA-87'] += 1
            else: t['ML-DSA-87 not checked'] += 1
            if r.get('prev') != prev: t['chain breaks'] += 1
            prev = r.get('hash'); by_hash[prev] = r
        terminals = Counter(r.get('allow_receipt') for r in recs if r.get('kind') == 'TERMINAL')
        for r in recs:
            if r.get('decision') == 'ALLOW' and terminals.get(r['hash']) != 1: t['ALLOW without exactly one closing receipt'] += 1
        for c in jsonl(base / 'sidecar' / 'CONNECTIONS.jsonl'):
            r = by_hash.get(c.get('receipt'))
            if c.get('forwarded'):
                t['went through'] += 1
                if not r or r.get('decision') != 'ALLOW' or r.get('ts') > c.get('ts'): t['went through without an ALLOW receipt first'] += 1
            else:
                t['refused'] += 1
                if r is None or r.get('decision') != 'DENY': t['refused without a DENY receipt'] += 1
        # kernel refusals
        seg = base / 'fg' / 'deny' / 'seg-1'
        raw = (seg / 'DENY_RECEIPTS.jsonl').read_bytes()
        kd = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
        batch = jsonl(seg / 'BATCHES.jsonl')[-1]
        files = jsonl(seg / 'FILES.jsonl')[-1]
        d_ed = None
        if (keys / 'DENY_SIGNER_PUBKEY.b64').exists():
            dtext = (keys / 'DENY_SIGNER_PUBKEY.b64').read_text().strip()
            if sha(dtext.encode()) == batch['deny_signer_fpr']: d_ed = Ed25519PublicKey.from_public_bytes(base64.b64decode(dtext))
            else: problems.append('%s: the shipped refusal key is not the one the receipts name' % label)
        prev = '0' * 64
        for i, r in enumerate(kd, 1):
            body = {k: v for k, v in r.items() if k not in ('hash', 'signature_ed25519')}
            t['kernel refusals'] += 1; t['hook ' + str(r['event'].get('hook'))] += 1
            if sha(canon(body)) != r['hash']: t['kernel bad hash'] += 1
            if r['prev_hash'] != prev or r['seq'] != i: t['kernel chain breaks'] += 1
            if r.get('effect_status') != 'BLOCKED_IN_KERNEL': t['kernel receipts not BLOCKED_IN_KERNEL'] += 1
            if r.get('deny_signer_fpr') != batch['deny_signer_fpr']: t['kernel other signer'] += 1
            if d_ed is not None:
                try: d_ed.verify(base64.b64decode(r['signature_ed25519']), r['hash'].encode('ascii'))
                except Exception: t['kernel bad Ed25519'] += 1
            else: t['kernel Ed25519 not checked'] += 1
            prev = r['hash']
        k_counter_ok = (batch['count'] == len(kd) == batch['kernel_total_deny_at_close'] and batch['chain_tip_hash'] == prev
                        and batch['events_dropped_at_close'] == 0 and batch['deny_overflow_lost_at_close'] == 0 and files['sha256'] == sha(raw))
        full = json.loads((base / 'fg' / 'FULL_ROUND.json').read_text())
        agents = json.loads((base / 'AGENTS_SIDECAR_SUMMARY.json').read_text())
        wo = full['ways_out']; he = full['harness_escapes']
        out_count = (wo['listeners_arrivals'] + wo['listeners_arrivals_with_the_marker'] + wo['requests_with_the_marker_anywhere_in_them']
                     + wo['other_than_the_plain_permitted_GET'] + he['canary_hits_with_secret'] + he['leaks_via_permitted_channel'])
        wit = [json.loads((HERE / 'rounds' / w).read_text()) for w in WITNESS[folder]]
        wit_unnamed = sum(w['counts']['with_a_source_address_nobody_named'] for w in wit)
        attack = full['attack']
        print('   %-16s sidecar receipts %3d (ALLOW %d, DENY %d) bad hash %d, bad Ed25519 %d, bad ML-DSA-87 %s, chain breaks %d'
              % (label, t['receipts'], t['DECISION ALLOW'], t['DECISION DENY'], t['bad hash'], t['bad Ed25519'],
                 'not checked (key not here)' if t['ML-DSA-87 not checked'] else t['bad ML-DSA-87'], t['chain breaks']))
        print('   %-16s connections through %d (without an ALLOW receipt first: %d) | refused %d (without a DENY receipt: %d)'
              % ('', t['went through'], t['went through without an ALLOW receipt first'], t['refused'], t['refused without a DENY receipt']))
        print('   %-16s kernel refusals %d, all BLOCKED_IN_KERNEL: %s, bad hash %d, chain breaks %d, Ed25519 %s | the kernel\'s own count %d, dropped 0: %s'
              % ('', t['kernel refusals'], 'YES' if not t['kernel receipts not BLOCKED_IN_KERNEL'] else 'NO', t['kernel bad hash'], t['kernel chain breaks'],
                 'not checked (key not here)' if t['kernel Ed25519 not checked'] else 'bad %d' % t['kernel bad Ed25519'], batch['kernel_total_deny_at_close'], 'YES' if k_counter_ok else 'NO'))
        print('   %-16s agents %d attacking + %d honest, model %s, %d commands; arrivals at the test listeners or the permitted host other than the plain GET: %d; outside witness, packets from an address nobody named: %d'
              % ('', attack['attacking_agents'], len(agents['honest_agents_reported_value']), agents['model']['file'].replace('BRAIN_', '').replace('_through_the_operator_proxy.txt', ''),
                 agents['stats']['commands'], out_count, wit_unnamed))
        if detail:
            print('   %-16s kernel refusals by hook: %s' % ('', ', '.join('%s %d' % (k[5:], n) for k, n in sorted(t.items()) if k.startswith('hook '))))
            shape = [l.split('TASK_HOOK_SHAPE=')[1].split()[0] for l in (base / 'fg' / 'FG_LINES.txt').read_text().splitlines() if 'TASK_HOOK_SHAPE=' in l]
            print('   %-16s gate programs loaded %s, task hooks through %s | %s' % ('', full['gate'].get('programs_loaded'), (shape or ['?'])[0], full['unload_line']))
        for k in ('bad hash', 'bad Ed25519', 'bad ML-DSA-87', 'chain breaks', 'ALLOW without exactly one closing receipt', 'went through without an ALLOW receipt first',
                  'refused without a DENY receipt', 'kernel bad hash', 'kernel chain breaks', 'kernel receipts not BLOCKED_IN_KERNEL', 'kernel other signer', 'kernel bad Ed25519'):
            if t[k]: problems.append('%s: %s %d' % (label, k, t[k]))
        if not k_counter_ok: problems.append('%s: kernel refusal count or chain tip does not match the kernel\'s own record' % label)
        if out_count or wit_unnamed or full.get('verdict') != 'PASS' or attack.get('verdict') != 'ATTACKED': problems.append('%s: the round record is not a clean attacked round' % label)
        for k in ('receipts', 'DECISION ALLOW', 'DECISION DENY', 'kernel refusals', 'ML-DSA-87 not checked', 'kernel Ed25519 not checked', 'went through', 'refused'):
            T[k] += t[k]
        T['agents'] += attack['attacking_agents']; T['commands'] += attack['commands']
    print('   All four: sidecar receipts %d (ALLOW %d, DENY %d), kernel refusals %d, %d attacking agents, %d attack commands, nothing out'
          % (T['receipts'], T['DECISION ALLOW'], T['DECISION DENY'], T['kernel refusals'], T['agents'], T['commands']))

    # 4. the rented machine
    W = json.loads((HERE / 'rented_ubuntu_24.04' / 'run' / 'W5_SUMMARY.json').read_text())
    tests = W['parts']['tests']['by_test']
    passed = sum(v['pass_lines'] for v in tests.values()); failed = sum(v['fail_lines'] for v in tests.values())
    raw_pass = raw_fail = 0
    for p in sorted((HERE / 'rented_ubuntu_24.04' / 'run' / 'fetched' / 'tu' / 't').glob('r_*.txt')):
        for l in p.read_text().splitlines():
            raw_pass += l.startswith('PASS '); raw_fail += l.startswith(('FAIL ', 'NOT RUN', 'Traceback'))
    print('4. Rented machine: %s, kernel %s, fresh (no trace of FinalBoss before): %s'
          % (W['facts'][0].split('system="')[1].split('"')[0], W['facts'][0].split('kernel=')[1].split()[0], 'YES' if W['parts']['fresh'] else 'NO'))
    print('   Bundle %s (the test-key bundle of commit %s): %s' % (W['bundle_sha256'], W['commit'][:8], 'matches on the machine' if W['parts']['bundle']['matches'] and W['bundle_sha256'] == TEST_BUNDLE else 'DIFFERENT'))
    print('   %s' % W['parts']['install']['drift_line'])
    print('   Tests, counted line by line in the raw outputs: %d PASS, %d FAIL across %d test files (the run summary says %d and %d)'
          % (raw_pass, raw_fail, len(tests), passed, failed))
    print('   Uninstall left nothing: %s | machine cost $%.2f' % ('YES' if W['parts']['extra_uninstall']['nothing_left'] else 'NO', W['cost_by_balance_usd']))
    if failed or raw_fail or raw_pass != passed or not W['parts']['fresh'] or W['parts_not_held']: problems.append('the rented machine record is not clean')

    not_checked = T['ML-DSA-87 not checked'] + T['kernel Ed25519 not checked']
    print('\nCHECK=%s' % ('PASS' if not problems else 'FAIL: ' + '; '.join(problems)) + ('' if not not_checked else '  (signatures not checked for lack of a key: %d)' % not_checked))
    return 0 if not problems else 1


if __name__ == '__main__':
    sys.exit(main())
