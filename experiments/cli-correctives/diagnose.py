"""Credential-free CLI corrective census. Public dependencies, no account calls."""
import argparse
import hashlib
import importlib.metadata
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import unittest

PROVIDERS = {
    "gitlab": ("glab", "ci", "run"),
    "colab": ("colab", "run"),
    "kaggle": ("kaggle", "kernels", "push"),
    "google-cloud": ("gcloud", "ai", "models", "list"),
}

def classify(data):
    s = data.decode("utf-8", "replace").lower()
    if "no module named 'six'" in s or 'no module named "six"' in s:
        return "MISSING_SIX"
    if "requires a different python" in s or "requires-python" in s:
        return "PYTHON_VERSION_INCOMPATIBLE"
    if "no matching distribution found" in s or "could not find a version that satisfies" in s:
        return "DISTRIBUTION_UNAVAILABLE"
    if "resolutionimpossible" in s or "conflicting dependencies" in s:
        return "DEPENDENCY_CONFLICT"
    if "no module named" in s or "importerror" in s:
        return "IMPORT_FAILURE"
    if "could not resolve" in s or "temporary failure in name resolution" in s or "connection timed out" in s:
        return "NETWORK_UNAVAILABLE"
    if "authenticate" in s or "credentials" in s or "api token" in s or "kaggle.json" in s:
        return "AUTH_BOUNDARY"
    return "UNKNOWN_FAILURE"

def run(args, cwd, env, seconds=30):
    # All arguments constructed locally from fixed operations; no shell/eval.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            p = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=err, start_new_session=True)
        except OSError:
            return dict(status="START_FAILURE"), b""
        try:
            code = p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            return dict(status="TIMEOUT"), b""
        out.seek(0, 2); size = out.tell(); out.seek(0)
        h = hashlib.sha256()
        while True:
            chunk = out.read(65536)
            if not chunk: break
            h.update(chunk)
        out.seek(0)
        first = out.read(65536)
        err.seek(0, 2); esize = err.tell()
        err.seek(max(0, esize - 65536)); tail = err.read()
        return dict(status="OK" if code == 0 else classify(first + tail),
                    exit=code, stdout_bytes=size, stdout_sha256=h.hexdigest(),
                    stderr_bytes=esize), first

def probe(executable, provider, work, env):
    records = []
    command = PROVIDERS[provider]
    for args in (["--help"], [*command[1:], "--help"], ["--version"]):
        r, output = run([executable, *args], work, env)
        r["args"] = args
        if args == ["--version"] and r.get("exit") == 0:
            # Numeric version projection, never raw version or diagnostics.
            match = re.search(rb"(?<![A-Za-z0-9])v?(\d+\.\d+\.\d+(?:[-.][A-Za-z0-9]+)*)", output)
            if match:
                r["version_observed"] = match.group(1).decode("ascii")
        records.append(r)
    return records

def pip_install(python, packages, work, env):
    return run([python, "-m", "pip", "--isolated", "--disable-pip-version-check",
                "--no-input", "install", "--index-url", "https://pypi.org/simple",
                *packages], work, env, 180)[0]

def get_venv(work, env):
    venv = work/"venv"
    r,_ = run([os.sys.executable,"-m","venv",str(venv)], work, env, 40)
    return (venv/"bin"/"python",r)

def qualify(provider):
    with tempfile.TemporaryDirectory(prefix="cli-corrective-") as directory:
        work=pathlib.Path(directory)
        home=work/"home";home.mkdir(mode=0o700)
        env={"HOME":str(home),"PATH":os.environ["PATH"],"CI":"1","LANG":"C.UTF-8",
             "NO_COLOR":"1","PAGER":"cat","CLOUDSDK_CORE_DISABLE_PROMPTS":"1",
             "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK":"1",
             "CLOUDSDK_CONFIG":str(home/"gcloud")}
        records=[]
        executable=shutil.which(PROVIDERS[provider][0],path=env["PATH"])
        if provider in ("colab","kaggle"):
            package={"colab":"google-colab-cli==0.8.0","kaggle":"kaggle==2.2.5"}[provider]
            python,v= get_venv(work,env); records.append({"stage":"venv","result":v})
            executable=None
            if v.get("exit")==0:
                install=pip_install(str(python),[package],work,env)
                records.append({"stage":"pinned-package","package":package,"result":install})
                candidate=python.parent/PROVIDERS[provider][0]
                if install.get("exit")==0 and candidate.is_file():
                    executable=str(candidate)
                    env["PATH"]=str(python.parent)+":"+env["PATH"]
                    before=probe(executable,provider,work,env)
                    records.append({"stage":"first-help","results":before})
                    if provider=="kaggle" and any(x.get("status")=="MISSING_SIX" for x in before):
                        correction=pip_install(str(python),["six==1.17.0"],work,env)
                        records.append({"stage":"corrective-dependency","package":"six==1.17.0","result":correction})
                        if correction.get("exit")==0:
                            records.append({"stage":"corrected-help","results":probe(executable,provider,work,env)})
                    final=next(x["results"] for x in reversed(records) if "results" in x)
                    status="HELP_OBSERVED" if all(x.get("exit")==0 for x in final[:2]) else "HELP_PARTIAL"
                    return {"provider":provider,"status":status,"stages":records}
        elif provider=="gitlab" and not executable:
            # Reuse Ubuntu's indexed public distro package, no sudo or privileged install.
            # The selected candidate version and package digest are retained; this is
            # discovery evidence, not a fully locked production supply chain.
            policy,out=run(["apt-cache","policy","glab"],work,env)
            records.append({"stage":"apt-candidate","result":policy})
            match=re.search(rb"Candidate:\s*([0-9][A-Za-z0-9.+:~\-]*)",out)
            if match:
                version=match.group(1).decode("ascii")
                download,_=run(["apt-get","download","glab="+version],work,env,100)
                records.append({"stage":"apt-download","version":version,"result":download})
                packages=list(work.glob("glab_*.deb"))
                if download.get("exit")==0 and len(packages)==1:
                    package=packages[0]
                    target=work/"deb"
                    extract,_=run(["dpkg-deb","-x",str(package),str(target)],work,env)
                    records.append({"stage":"apt-extract","package_sha256":hashlib.sha256(package.read_bytes()).hexdigest(),"result":extract})
                    binary=target/"usr/bin/glab"
                    if extract.get("exit")==0 and binary.is_file():
                        executable=str(binary)
        if executable:
            final=probe(executable,provider,work,env)
            records.append({"stage":"help","results":final})
            return {"provider":provider,"status":"HELP_OBSERVED" if all(x.get("exit")==0 for x in final[:2]) else "HELP_PARTIAL","stages":records}
        return {"provider":provider,"status":"INSTALL_OR_DISCOVERY_BLOCKED","stages":records}

class ClassifierTests(unittest.TestCase):
    def test_six(self): self.assertEqual(classify(b"ModuleNotFoundError: No module named 'six'"),"MISSING_SIX")
    def test_auth(self): self.assertEqual(classify(b"credentials unavailable"),"AUTH_BOUNDARY")
    def test_unknown(self): self.assertEqual(classify(b"arbitrary error secret-like fixture"),"UNKNOWN_FAILURE")
    def test_distribution(self): self.assertEqual(classify(b"No matching distribution found"),"DISTRIBUTION_UNAVAILABLE")
    def test_conflict(self): self.assertEqual(classify(b"ResolutionImpossible"),"DEPENDENCY_CONFLICT")
    def test_network(self): self.assertEqual(classify(b"Temporary failure in name resolution"),"NETWORK_UNAVAILABLE")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--provider",choices=PROVIDERS,required=True)
    parser.add_argument("--output",required=True)
    args=parser.parse_args()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(ClassifierTests)
    tests=unittest.TextTestRunner(verbosity=1).run(suite)
    if not tests.wasSuccessful():return 1
    r=qualify(args.provider)
    r.update(source_sha=os.environ.get("QUALIFICATION_SHA","local"),run_id=os.environ.get("GITHUB_RUN_ID","local"),
             architecture=platform.machine(),classifier_tests=tests.testsRun,account_calls_requested=0,
             authentication_qualified=False,dependency_lock_complete=False)
    pathlib.Path(args.output).write_text(json.dumps(r,indent=2)+"\n")
    print(args.provider,r["status"])
    return 0
if __name__=="__main__":raise SystemExit(main())
