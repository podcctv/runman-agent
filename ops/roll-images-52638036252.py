"""Promote the exact verified Runman build without deleting the rolling release."""
import json, hashlib, os, pathlib, shutil, subprocess as sp, time

repo=os.environ['GITHUB_REPOSITORY']
assert repo=='podcctv/runman-agent'
prefix='repos/'+repo
target='4cf7deff4059e6fc490ee3f75ead7030eaa31dd6'
prior='0d3513db00ee93c8aaa22aa32d689c7a35b282ba'
serial="20261229.12"
rid=455371621
old={"images.json":[782791939,"sha256:c44a7734c2ef9002ada96797b8ace2babaed792f9a5cbea8cefce7f4dd8ab6ab"],"rootfs-alpine-amd64.tar.zst":[782791936,"sha256:ddc8069b1c8104fd8ff1c2f9a02f3c5da5de50b8636663c47f938dbf4d8096e1"],"rootfs-alpine-arm64.tar.zst":[782791941,"sha256:6edee8bf80d6244e0c21850a7e4db560ed677b65f48103c177b93be97ec9e47f"],"rootfs-debian-amd64.tar.zst":[782791938,"sha256:e55bea4d84535beb19b26bc9dca9d363e0455bd68598bd0718a1f0906bb72e58"],"rootfs-debian-arm64.tar.zst":[782791937,"sha256:bb2a32e49f7e519f784d2cfdd6c2a5f82b65bfc5800a5a24aaa8f8df5aba5c8f"]}
order=sorted(old, key=lambda x:x=='images.json')
def api(path,method='GET',**body):
    args=['gh','api',prefix+'/'+path,'-X',method]
    if body: args+=['--input','-']
    result=sp.check_output(args,input=json.dumps(body).encode() if body else None,timeout=45)
    return json.loads(result) if result else None
def tag():
    return api("git/ref/tags/images")['object']['sha']
def release():
    rel=api("releases/tags/images")
    assert rel['id']==rid and not rel['immutable'] and not rel['draft']
    return {a['name']:[a['id'],a['digest']] for a in rel['assets']}
def digest(p):
    return 'sha256:'+hashlib.sha256(p.read_bytes()).hexdigest()
def check():
    assert api('branches/main')['commit']['sha']==target
    assert tag()==prior and release()==old
def rename(aid,name):
    ret=api(f'releases/assets/{aid}', 'PATCH', name=name)
    assert ret['name']==name
def move(sha):
    ret=api('git/refs/tags/images','PATCH',sha=sha,force=(sha==prior))
    assert ret['object']['sha']==sha
def verify_files(root):
    assert set(p.name for p in root.iterdir())==set(old)
    return {n:digest(root/n) for n in order}
check()
assert verify_files(pathlib.Path('rollback'))=={n:old[n][1] for n in order}
d=pathlib.Path('dist')
candidate=verify_files(d)
m=json.loads((d/'images.json').read_bytes())
assert m['version']==1 and len(m['images'])==4
for item in m['images']:
    assert item['serial']==serial and item['file'] in order[:-1]
    (d/(item['file'][:-8]+'.json')).write_text(json.dumps(item))
sp.run(['bash','images/manifest.sh','dist'],check=True)
assert candidate['images.json']==digest(d/'images.json')
stage=pathlib.Path('stage')
stage.mkdir()
for n in order: shutil.copy(d/n,stage/('next-'+n))
sp.run(['gh','release','upload','images',*map(str,stage.iterdir()),'-R',repo],check=True,timeout=180)
current=release()
assert all(current[n]==old[n] for n in order)
new={n:current['next-'+n] for n in order}
assert all(new[n][1]==candidate[n] for n in order)
assert tag()==prior and api('branches/main')['commit']['sha']==target
print('Staged and verified',candidate,flush=True)
try:
    for n in order:
        rename(old[n][0],'previous-'+n)
        rename(new[n][0],n)
    move(target)
    api(f'releases/{rid}','PATCH',target_commitish=target,make_latest="false")
    assert tag()==target
    assert all(release()[n]==new[n] for n in order)
    sp.run(['gh','release','download','images','-R',repo,'-D','live',*[v for n in order for v in ('-p',n)]],check=True,timeout=180)
    assert verify_files(pathlib.Path('live'))==candidate
except BaseException:
    print('Restoring previous release', flush=True)
    current=release()
    for n in order:
        if current.get(n)==new[n]: rename(new[n][0],'next-'+n)
        if current.get('previous-'+n)==old[n]: rename(old[n][0],n)
    if tag()==target: move(prior)
    api(f'releases/{rid}','PATCH',target_commitish=prior,make_latest="false")
    assert all(release()[n]==old[n] for n in order)
    raise
print('Published and re-downloaded',serial,flush=True)
for n in order:
    assert release()['previous-'+n]==old[n]
    api('releases/assets/'+str(old[n][0]),'DELETE')
assert release()==new
