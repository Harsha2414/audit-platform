"""Run client code only inside a locked-down Docker container (design §8 and step 5 "walls").

Every run:   --network none, --cap-drop ALL, --security-opt no-new-privileges, --read-only root filesystem,
             tmpfs /tmp, --pids-limit, --memory, --cpus, non-root user, only the fix work copy mounted at
             /work, a hard timeout. Output is masked and cut before anyone (or any AI) sees it.
Installing:  dependencies are downloaded with install scripts OFF (npm --ignore-scripts, pip wheels only),
             so no client or package code runs while the network is on.
Commands:    only an allow-list (test, lint, typecheck, build scripts the project defines), parsed without
             a shell. Anything else is refused.
"""
import json
import os
import re
import shlex
import subprocess

IMAGE = os.environ.get("CLEARWARD_SANDBOX_IMAGE", "clearward-sandbox:1")
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_OUT = 6000
SCRIPT_OK = re.compile(r"^(test|lint|typecheck|type-check|check|build)([:\-][\w:\-]+)?$")


class SandboxError(Exception):
    pass


def _run(argv, timeout):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError:
        return 127, "docker not installed"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"


class Sandbox:
    def __init__(self, workdir, state, mask, runner=_run, image=IMAGE):
        self.workdir = os.path.realpath(workdir)
        self.state = state
        self.mask = mask
        self.runner = runner
        self.image = image

    # ---------------------------------------------------------------- docker
    @staticmethod
    def available(runner=_run):
        code, out = runner(["docker", "info", "--format", "{{.ServerVersion}}"], 30)
        return code == 0, out.strip()[:200]

    @staticmethod
    def build_image(image=IMAGE):
        """Shows Docker's progress as it happens (the first build downloads the base image)."""
        try:
            return subprocess.run(["docker", "build", "-t", image, os.path.join(HERE, "sandbox")], timeout=1800).returncode
        except FileNotFoundError:
            return 127
        except subprocess.TimeoutExpired:
            return 124

    def _user(self):
        """Run as the (non-root) user who owns the work copy, so it can be written on Linux hosts too.
        Docker Desktop on Mac maps permissions loosely; a Linux host doesn't. Never root: if the audit itself
        runs as root, use 10001 and give the work copy to that user."""
        uid = os.getuid() if hasattr(os, "getuid") else 10001
        if uid != 0:
            return f"{uid}:{os.getgid()}"
        for root, dirs, files in os.walk(self.workdir):
            for n in [root] + [os.path.join(root, x) for x in dirs + files]:
                try:
                    os.lchown(n, 10001, 10001)
                except OSError:
                    pass
        return "10001:10001"

    def _docker(self, argv, network=False, timeout=300):
        cmd = ["docker", "run", "--rm",
               "--network", "bridge" if network else "none",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--read-only", "--tmpfs", "/tmp:rw,exec,size=1g",
               "--pids-limit", "512", "--memory", "3g", "--cpus", "2",
               "--user", self._user(),
               "-v", f"{self.workdir}:/work:rw", "-w", "/work",
               "-e", "HOME=/tmp", "-e", "CI=1", "-e", "PYTHONPATH=/work/.pydeps",
               self.image] + list(argv)
        code, out = self.runner(cmd, timeout)
        text = self.mask(out)
        if len(text) > MAX_OUT:
            text = "…[cut]…\n" + text[-MAX_OUT:]
        self.state.trace("sandbox_run", argv=" ".join(argv)[:200], network=network, exit=code, chars=len(out))
        return code, text

    # ---------------------------------------------------------------- what may run
    def scripts(self):
        try:
            with open(os.path.join(self.workdir, "package.json"), encoding="utf-8") as fh:
                return (json.load(fh).get("scripts") or {})
        except (OSError, ValueError):
            return {}

    def install(self):
        """Download dependencies with install scripts off. Returns (code, output)."""
        if os.path.exists(os.path.join(self.workdir, "package-lock.json")):
            return self._docker(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], network=True, timeout=900)
        if os.path.exists(os.path.join(self.workdir, "package.json")):
            return self._docker(["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"], network=True, timeout=900)
        if os.path.exists(os.path.join(self.workdir, "requirements.txt")):
            return self._docker(["python3", "-m", "pip", "install", "--only-binary=:all:", "--target", "/work/.pydeps",
                                 "-r", "requirements.txt"], network=True, timeout=900)
        return 0, "no dependency file"

    def parse(self, command):
        """Allow-list check. Returns argv or raises SandboxError."""
        try:
            argv = shlex.split(command or "")
        except ValueError as e:
            raise SandboxError(f"can't parse command: {e}")
        if not argv:
            raise SandboxError("empty command")
        if any(re.search(r"[;&|`$<>]", a) for a in argv):
            raise SandboxError("shell syntax is not allowed; give one plain command")
        s = self.scripts()
        if argv == ["npm", "test"] or argv == ["npm", "run", "test"]:
            if "test" not in s:
                raise SandboxError("this project has no npm test script")
            return argv
        if argv[:2] == ["npm", "run"] and len(argv) == 3:
            if argv[2] not in s:
                raise SandboxError(f"no npm script named {argv[2]!r}; available: {', '.join(sorted(s)) or 'none'}")
            if not SCRIPT_OK.match(argv[2]):
                raise SandboxError("only test, lint, typecheck, check and build scripts may run")
            return argv
        if argv[:2] == ["npx", "tsc"] and all(a in ("--noEmit", "-p", "--project", "tsconfig.json") or a.endswith(".json")
                                              for a in argv[2:]):
            return argv
        if argv[:2] == ["npx", "eslint"] and all(not a.startswith("--fix") for a in argv[2:]):
            return argv
        if argv[:3] in (["python3", "-m", "pytest"],) or argv[:1] == ["pytest"]:
            return argv
        if argv[:2] == ["node", "--test"]:
            return argv
        raise SandboxError("not an allowed command. Allowed: npm test, npm run <test|lint|typecheck|check|build "
                           "script>, npx tsc --noEmit, npx eslint <paths>, python3 -m pytest, node --test")

    def run(self, command, timeout=600):
        return self._docker(self.parse(command), network=False, timeout=timeout)

    def test_command(self):
        s = self.scripts()
        t = s.get("test", "")
        if t and "no test specified" not in t:
            return "npm test"
        for name in ("typecheck", "type-check", "lint", "build"):
            if name in s:
                return f"npm run {name}"
        if os.path.exists(os.path.join(self.workdir, "pytest.ini")) or os.path.isdir(os.path.join(self.workdir, "tests")):
            return "python3 -m pytest -q"
        return None
