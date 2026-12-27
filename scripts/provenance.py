#!/usr/bin/env python3
"""How the advisories of the corpus were published and credited (R24). Reads data/advisories.json and the list of the
224, writes data/full/provenance.json. Counts only; no account is named in the output."""
import csv, json, os, re, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data')
adv = {x['ghsa_id']: x for x in json.load(open(os.path.join(R, 'advisories.json')))}
ids = [r['id'] for r in csv.DictReader(open(os.path.join(R, 'full', 'classification_224_current.csv')))]
S = [adv[i] for i in ids]; assert len(S) == 224
y = [x for x in adv.values() if x['published_at'].startswith('2026')]
pub = collections.Counter((x['publisher'] or {}).get('login') for x in S)
cred = collections.Counter()
for x in S:
    for l in {c.get('login') for c in (x['credits'] or [])}: cred[l] += 1
ai = lambda d: bool(re.search(r"AI assistant|\bLLM\b|language model|AI-assisted|AI-driven|\bAI\b", d or ''))
fz = lambda d: bool(re.search(r"fuzz", d or '', re.I))
out = collections.OrderedDict(
    published_2026=len(y), published_2026_jan_may=sum(1 for x in y if x['published_at'][5:7] < '06'),
    corpus=len(S), corpus_published_by_most_frequent_account=pub.most_common(1)[0][1], corpus_publishing_accounts=len(pub),
    corpus_with_credit=sum(1 for x in S if x['credits']), corpus_without_credit=sum(1 for x in S if not x['credits']),
    corpus_credited_to_most_frequent_reporter=cred.most_common(1)[0][1], corpus_distinct_credited_accounts=len(cred),
    corpus_text_states_language_model=sum(1 for x in S if ai(x['description'])),
    corpus_text_states_fuzzing=sum(1 for x in S if fz(x['description'])),
    corpus_text_states_either=sum(1 for x in S if ai(x['description']) or fz(x['description'])))
json.dump(out, open(os.path.join(R, 'full', 'provenance.json'), 'w'), indent=1)
print(json.dumps(out))
