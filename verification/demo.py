import os,pathlib,subprocess,sys,xml.etree.ElementTree as ET
root=pathlib.Path(os.environ['DEMO_WORK_ROOT']);root.mkdir(parents=True,exist_ok=True)
source=pathlib.Path(os.environ['PYTHONPATH'].split(os.pathsep)[0])
env=os.environ.copy();env.update(PYTEST_ADDOPTS='',DJANGO_SETTINGS_MODULE='tests.settings_concurrency')
args=[sys.executable,'-B','-m','pytest','-q','-s',str(pathlib.Path(__file__).parent/'test_contract_independent.py'),'--ds=tests.settings_concurrency','-o','addopts=','-o','cache_dir='+str(root/'cache'),'--basetemp',str(root/'tmp'),'--junitxml',str(root/'results.xml'),'--disable-socket','--allow-hosts=127.0.0.1,::1']
print('Real login views, temporary database',flush=True)
q=subprocess.run(args,cwd=source,env=env,capture_output=True,timeout=60)
(root/'stdout.log').write_bytes(q.stdout);(root/'stderr.log').write_bytes(q.stderr)
for line in q.stdout.decode('utf8','replace').splitlines():
 if line.startswith('direct backup POST'):print(line,flush=True)
cases=list(ET.parse(root/'results.xml').getroot().iter('testcase'));failed=0
for case in cases:
 bad=case.find('failure') is not None or case.find('error') is not None;failed+=int(bad)
 print(('FAIL ' if bad else 'PASS ')+case.attrib['name'].removeprefix('test_'),flush=True)
print(f'Completed {len(cases)}: {len(cases)-failed} passed, {failed} failed',flush=True)
raise SystemExit(q.returncode)
