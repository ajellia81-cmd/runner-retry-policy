#!/usr/bin/env python3
"""Conservative GitHub Actions runner-nonacquisition controller. No credentials embedded."""
import argparse, datetime, json, re, subprocess, sys, time
from urllib.parse import quote, urlencode

ACTIVE = {'queued', 'in_progress', 'waiting', 'requested', 'pending'}
INTEL = {'macos-15-intel', 'macos-26-intel'}
ARM = {'macos-14', 'macos-15', 'macos-26', 'macos-latest', 'xcode-27'}
NO_RUNNER = re.compile(r'(?:job (?:was |has )?not (?:been )?acquired by (?:a )?runner|(?:no|unable to acquire a) hosted runner (?:was |could be )?available|runner (?:was |could )?not (?:be )?assigned to (?:the |this )?job|job (?:was |has )?not (?:been )?picked up by (?:a )?runner)', re.I)
DENY = re.compile(r'quota|billing|payment|spending limit|permission|authentication|unauthori[sz]ed|rate limit|account suspend|terms of service', re.I)
POLICY_REPO = 'ajellia81-cmd/runner-retry-policy'

class Stop(Exception): pass

def gh_api(path, payload=None):
    cmd = ['gh', 'api', '-H', 'Accept: application/vnd.github+json', path]
    if payload is not None: cmd += ['--method', 'POST', '--input', '-']
    p = subprocess.run(cmd, input=json.dumps(payload) if payload is not None else None, text=True, capture_output=True, timeout=60)
    if p.returncode: raise Stop('GitHub API rejected or unavailable; no automatic repeat: ' + p.stderr.strip()[:300])
    return json.loads(p.stdout) if p.stdout.strip() else None

def load_policy(api=gh_api):
    # This is a public data-only policy; never send the caller's token cross-repository.
    from urllib.request import urlopen
    try:
        with urlopen(f'https://raw.githubusercontent.com/{POLICY_REPO}/main/policy.json', timeout=30) as response:
            data = response.read(65537)
        if len(data) > 65536: raise Stop('Policy too large')
        return parse_policy(json.loads(data))
    except (OSError, ValueError) as e: raise Stop('Cannot read shared policy: ' + str(e)[:180])

def parse_policy(p):
    priority = p['intel_priority']; delays = p['backoff_seconds']; poll = p['poll_seconds']
    if p['version'] != 1 or not priority or not set(priority) <= INTEL or len(set(priority)) != len(priority): raise Stop('Unsupported policy')
    if not delays or any(type(x) != int or x < 600 for x in delays) or not 60 <= poll <= 1800 or p['retry_count_cap'] is not None: raise Stop('Unsafe policy')
    return p

def classify(job, annotations):
    if job.get('status') in ACTIVE: return 'wait'
    if job.get('status') != 'completed': return 'stop'
    if job.get('conclusion') == 'success': return 'success'
    if job.get('conclusion') not in ('failure','cancelled','timed_out'): return 'stop'
    if job.get('runner_id') or job.get('runner_name') or job.get('steps'): return 'stop'
    msg = '\n'.join(str(a.get('message',''))+' '+str(a.get('title','')) for a in annotations)
    if DENY.search(msg) or not NO_RUNNER.search(msg): return 'stop'
    return 'retry'

def records(api, path, key):
    sep='&' if '?' in path else '?'
    out=[]
    for i in range(1,11):
        page=api(f'{path}{sep}per_page=100&page={i}')
        arr=page[key] if isinstance(page,dict) else page
        out+=arr
        if len(arr)<100:return out
    raise Stop('Unbounded result set; refusing to risk duplicate runs')

def get_run(api, repo, run_id): return api(f'repos/{repo}/actions/runs/{run_id}')
def get_job(api, repo, run_id, name):
    jobs=records(api, f'repos/{repo}/actions/runs/{run_id}/jobs?filter=latest', 'jobs')
    picked=[j for j in jobs if j.get('name')==name]
    if len(picked)!=1:raise Stop('Expected one exact job name; no action')
    return picked[0]

def check_no_duplicate(api, repo, run, expected):
    q=urlencode({'head_sha':expected})
    runs=records(api,f'repos/{repo}/actions/workflows/{run["workflow_id"]}/runs?{q}','workflow_runs')
    for other in runs:
        if other['id']==run['id']:continue
        if other.get('status') in ACTIVE:raise Stop('Another active run for same workflow and source; no duplicate')
        if other.get('conclusion')=='success':raise Stop('Existing successful run for same workflow and source; verify artifact instead')
    return {r['id'] for r in runs}

def one_check(api, cfg, run_id, policy, apply=False):
    repo=cfg['repo']; run=get_run(api,repo,run_id)
    if run.get('head_repository') and run['head_repository'].get('full_name') != repo: raise Stop('Foreign head repository; no action')
    if run.get('head_sha')!=cfg['sha']:raise Stop('Source pin differs; no action')
    if run.get('status') in ACTIVE:return ('wait',run_id)
    if run.get('status')!='completed':raise Stop('Run has unexpected state')
    if run.get('conclusion')=='success': return ('success',run_id)
    job=get_job(api,repo,run_id,cfg['job'])
    if job.get('runner_id') or job.get('runner_name') or job.get('steps'):raise Stop('Job was assigned or steps exist; not runner nonacquisition')
    annotations=records(api,f'repos/{repo}/check-runs/{job["id"]}/annotations',None)
    decision=classify(job,annotations)
    if decision!='retry':raise Stop('No explicit, safe runner nonacquisition evidence; no action')
    prev_ids=check_no_duplicate(api,repo,run,cfg['sha'])
    current_labels=set(job.get('labels') or [])
    if not current_labels & (INTEL | ARM):raise Stop('Unrecognized runner label')
    if current_labels & (INTEL | ARM) and current_labels - (INTEL | ARM):raise Stop('Unexpected extra runner labels; cannot verify standard free host')
    eligible=[x for x in policy['intel_priority'] if x in cfg.get('compatible_intel',[])]
    if eligible and not current_labels & INTEL:
        # Only a caller-approved existing workflow input and pinned ref; no workflow mutation.
        dispatch=cfg.get('intel_dispatch')
        if not dispatch:raise Stop('Intel switch requires an existing approved workflow_dispatch runner input and pinned ref')
        ref=dispatch['ref']; input_name=dispatch['runner_input']; values=dict(dispatch['inputs'])
        if values.get(input_name) not in ARM | INTEL:raise Stop('Runner input was not a supported standard runner')
        ref_actual=api(f'repos/{repo}/commits/{quote(ref,safe="")}')['sha']
        if ref_actual!=cfg['sha']:raise Stop('Dispatch ref moved; no action')
        values[input_name]=eligible[0]
        if not apply:return ('plan-intel',run_id)
        reply=api(f'repos/{repo}/actions/workflows/{run["workflow_id"]}/dispatches',{'ref':ref,'inputs':values})
        # Never blindly repeat an accepted but ambiguous dispatch.
        new_id=reply.get('workflow_run_id') if isinstance(reply,dict) else None
        if not new_id:
            time.sleep(15)
            q=urlencode({'head_sha':cfg['sha'],'event':'workflow_dispatch'})
            new=[r for r in records(api,f'repos/{repo}/actions/workflows/{run["workflow_id"]}/runs?{q}','workflow_runs') if r['id'] not in prev_ids]
            if len(new)!=1:raise Stop('Dispatch accepted, result ambiguous; inspect manually, do not dispatch again')
            new_id=new[0]['id']
        if get_run(api,repo,new_id).get('head_sha')!=cfg['sha']:raise Stop('New run pin mismatch; stop and inspect')
        return ('dispatched-intel',new_id)
    # GitHub's own limits remain binding. Do not reset counters or create runs to evade them.
    if run.get('run_attempt',0)>=50:raise Stop('GitHub run-attempt limit reached; do not bypass')
    if not apply:return ('plan-rerun',run_id)
    api(f'repos/{repo}/actions/jobs/{job["id"]}/rerun',{})
    return ('rerun',run_id)

def self_test():
    j={'status':'completed','conclusion':'failure','runner_id':None,'runner_name':None,'steps':[]}
    a=[{'message':'The job was not acquired by Runner of type hosted.'}]
    assert classify(j,a)=='retry'
    for update in ({'status':'queued'},{'runner_id':123},{'runner_name':'mac'},{'steps':[{'name':'Set up job'}]},{'conclusion':'success'},{'conclusion':'skipped'}):
        assert classify(j|update,a)!='retry'
    assert classify(j,[])=='stop'; assert classify(j,a+[{'message':'billing limit reached'}])=='stop'
    assert classify(j,[{'message':'cancelled by user'}])=='stop'
    p=parse_policy({'version':1,'intel_priority':['macos-15-intel'],'backoff_seconds':[600,1200,1800],'poll_seconds':300,'retry_count_cap':None})
    cfg={'repo':'owner/repo','sha':'a'*40,'job':'ios','compatible_intel':['macos-15-intel'],'intel_dispatch':{'ref':'pinned','runner_input':'runner','inputs':{'runner':'macos-15'}}}
    run={'id':1,'workflow_id':2,'run_attempt':1,'head_sha':'a'*40,'status':'completed','conclusion':'failure'}
    job=j|{'id':3,'name':'ios','labels':['macos-15']}
    writes=[]
    def mock(path,payload=None):
        if payload is not None:writes.append((path,payload));return {'workflow_run_id':4}
        if path.endswith('/runs/1'):return run
        if path.endswith('/runs/4'):return run|{'id':4}
        if '/jobs?' in path:return {'jobs':[job]}
        if '/annotations?' in path:return a
        if '/workflows/2/runs?' in path:return {'workflow_runs':[run]}
        if '/commits/pinned' in path:return {'sha':'a'*40}
        raise AssertionError(path)
    assert one_check(mock,cfg,1,p)==('plan-intel',1) and not writes
    assert one_check(mock,cfg,1,p,True)==('dispatched-intel',4) and writes[-1][1]['inputs']['runner']=='macos-15-intel'
    writes.clear();job['labels']=['macos-15-intel'];assert one_check(mock,cfg,1,p,True)==('rerun',1) and writes[0][0].endswith('/jobs/3/rerun')
    run['status']='queued';writes.clear();assert one_check(mock,cfg,1,p,True)==('wait',1) and not writes
    run['status']='completed';run['run_attempt']=50
    try:one_check(mock,cfg,1,p,True);raise AssertionError('limit bypass')
    except Stop:pass
    assert not writes
    print('PASS: explicit nonacquisition, failure/cancel/assignment guard, dry-run, Intel dispatch pin, rerun, active and GitHub cap guard')

def main():
    a=argparse.ArgumentParser();a.add_argument('--config');a.add_argument('--run-id',type=int);a.add_argument('--apply',action='store_true');a.add_argument('--watch',action='store_true');a.add_argument('--self-test',action='store_true');ns=a.parse_args()
    if ns.self_test:self_test();return
    if not ns.config or not ns.run_id:a.error('config and run-id required')
    if ns.watch and not ns.apply:a.error('watch requires --apply')
    with open(ns.config) as f:cfg=json.load(f)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',cfg['repo']) or not re.fullmatch(r'[0-9a-f]{40}',cfg['sha']):raise Stop('Expected repo and immutable full SHA')
    if not cfg.get('free_standard_only') or not cfg.get('exclusive_controller'):raise Stop('Confirm free budget and single exclusive controller in project config')
    run_id=ns.run_id; retries=0; last_action=None
    while True:
        policy=load_policy()
        # Avoid reissuing any mutation while GitHub still shows the prior terminal attempt.
        if last_action is not None:
            r=get_run(gh_api,cfg['repo'],run_id)
            if (r['id'],r.get('run_attempt'))==last_action and r.get('status')=='completed':raise Stop('Accepted action not yet reflected; do not issue duplicate')
        state,new_id=one_check(gh_api,cfg,run_id,policy,False)
        print(datetime.datetime.now(datetime.timezone.utc).isoformat(),state,run_id,flush=True)
        if state=='success' or not ns.apply:return
        if state=='wait':
            if not ns.watch:return
            time.sleep(policy['poll_seconds']);continue
        # delay before any write, then re-fetch and re-validate current state and policy.
        time.sleep(policy['backoff_seconds'][min(retries,len(policy['backoff_seconds'])-1)])
        policy=load_policy();prev=get_run(gh_api,cfg['repo'],run_id)
        state,new_id=one_check(gh_api,cfg,run_id,policy,True)
        print(state,new_id,flush=True)
        if state=='success' or not ns.watch:return
        if state in ('rerun','dispatched-intel'):
            retries+=1;last_action=(prev['id'],prev.get('run_attempt'));run_id=new_id
        time.sleep(policy['poll_seconds'])

if __name__=='__main__':
    try:main()
    except (Stop, KeyError, ValueError, subprocess.TimeoutExpired) as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
