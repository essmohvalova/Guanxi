"""Recompute paired diagnostic statistics in nanoseconds using only the CSV data."""
import csv, json, sys
from pathlib import Path
from collections import Counter

root = Path(sys.argv[1])
policy = 'feb199962cdf5d4b0c5d3db2f3a8f7a6f54c62b8ce53cce13e624cd413eef9ae'
probes = [('allow','Allow'), ('allow_send','Allow'), ('deny_late_forbid','ExplicitForbid'), ('implicit_deny','ImplicitDeny')]

def quant(rows, key, pct):
    return sorted(r[key] for r in rows)[(pct*len(rows)+99)//100 - 1]

def summary(rows):
    if not rows:
        return {'n':0}
    wall = sum(r['wall_ns'] for r in rows)
    cpu = sum(r['cpu_ns'] for r in rows)
    q = dict(n=len(rows), wall_ge1ms=sum(r['wall_ns']>=1000000 for r in rows),
             wall_ge2ms=sum(r['wall_ns']>=2000000 for r in rows),
             cpu_ge1ms=sum(r['cpu_ns']>=1000000 for r in rows),
             cpu_ge2ms=sum(r['cpu_ns']>=2000000 for r in rows),
             negative_gaps=sum(r['gap_ns']<0 for r in rows),
             cpu_ns_total=cpu, wall_ns_total=wall, cpu_wall_frac=cpu/wall if wall else None)
    for k in ('wall_ns','cpu_ns','gap_ns'):
        q[k] = {f'p{p}':quant(rows,k,p) for p in (50,95,99)}
        q[k].update(min=min(r[k] for r in rows),max=max(r[k] for r in rows))
    return q

report={}
allrows=[]
for phase in ('a1','b','a2'):
    with (root/(phase+'.csv')).open() as f:
        rows = list(csv.DictReader(f))
    assert Counter(r['kind'] for r in rows)==dict(empty=1000,busy=1,sleep=1,dense_1024=5000)
    for r in rows:
        assert r['policy_sha256']==policy
        for k in ('wall_ns','cpu_ns','seq','block'):
            r[k]=int(r[k])
            assert r[k]>=0
        r['gap_ns']=r['wall_ns']-r['cpu_ns']
        r['phase']=phase
    group={k:summary([r for r in rows if r['kind']==k]) for k in ('empty','sleep','busy')}
    measured=[r for r in rows if r['kind']=='dense_1024']
    for i,r in enumerate(measured):
        assert (r['block'],r['seq'])==divmod(i,500)
        assert r['wall_ns']>0 and r['cpu_ns']>0
        assert (r['class'],r['expected'])==probes[i%4] and r['expected']==r['actual']
    group['empty']['cpu_value_counts_ns']=dict(Counter(r['cpu_ns'] for r in rows if r['kind']=='empty'))
    group['blocks']=[summary(measured[i:i+500]) for i in range(0,5000,500)]
    group['class']={c:summary([r for r in measured if r['class']==c]) for c,_ in probes}
    # Each reference is the single observation at the nearest-rank median wall of the same class and phase.
    refs={c:sorted((r for r in measured if r['class']==c),key=lambda r:r['wall_ns'])[624] for c,_ in probes}
    for r in measured:
        ref=refs[r['class']]
        for key in ('wall_ns','cpu_ns'):
            r['excess_'+key]=r[key]-ref[key]
    group['reference_rows']=refs
    allrows.extend(measured)
    report[phase]=group
def tails(rows):
    out={}
    for name,cut in [('all',0),('ge1ms',1000000),('ge2ms',2000000)]:
        sub=[r for r in rows if r['wall_ns']>=cut]
        stats=summary(sub)
        if sub:
            stats['max_wall_row']=max(sub,key=lambda r:r['wall_ns'])
            stats['cpu_below_cut']=sum(r['cpu_ns']<cut for r in sub)
            stats['gap_ge100us']=sum(r['gap_ns']>=100000 for r in sub)
            if cut:
                wall=sum(r['excess_wall_ns'] for r in sub)
                cpu=sum(r['excess_cpu_ns'] for r in sub)
                stats.update(excess_wall_ns=wall,excess_cpu_ns=cpu,excess_cpu_frac=cpu/wall if wall>0 else None)
        out[name]=stats
    return out
for i,phase in enumerate(('a1','b','a2')):
    report[phase].update(tails(allrows[i*5000:i*5000+5000]))
report['pooled']=tails(allrows)
print(json.dumps(report,indent=2))
