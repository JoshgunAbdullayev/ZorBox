"""
ZorBox Startup Orchestrator
───────────────────────────
Manages Redis, Celery worker, and the FastAPI (Uvicorn) server as a
single process group.  On SIGINT / SIGTERM (or normal exit) every child
process is terminated gracefully before the orchestrator exits — no more
orphaned / zombie Celery workers.
"""

import atexit
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# ── Globals ──────────────────────────────────────────────────────────────────
_child_processes: list[subprocess.Popen] = []   # every Popen we need to reap
_shutting_down = False                          # guard against double-cleanup


# ── Helpers ──────────────────────────────────────────────────────────────────

def is_redis_running(host: str = "localhost", port: int = 6379) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except (socket.error, ConnectionRefusedError):
        return False


def get_venv_python() -> str:
    """Return the path to the virtual-env Python interpreter (if any)."""
    project_root = Path(__file__).parent.absolute()
    candidates = [
        project_root / ".venv" / "bin" / "python",
        project_root / "venv" / "bin" / "python",
        project_root / ".venv" / "Scripts" / "python.exe",
        project_root / "venv" / "Scripts" / "python.exe",
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    return sys.executable


# ── Graceful shutdown ────────────────────────────────────────────────────────

def _shutdown_children() -> None:
    """Terminate every tracked child process, then wait for it to exit."""
    global _shutting_down
    if _shutting_down:
        return
    _shutting_down = True

    for proc in reversed(_child_processes):
        if proc.poll() is not None:
            # Already exited
            continue
        name = " ".join(proc.args) if isinstance(proc.args, list) else str(proc.args)
        print(f"\n[*] Stopping child process (PID {proc.pid}): {name}")
        try:
            # Graceful: SIGTERM first
            proc.terminate()
            try:
                proc.wait(timeout=5)
                print(f"[+] PID {proc.pid} exited gracefully.")
            except subprocess.TimeoutExpired:
                # Forceful: SIGKILL
                print(f"[!] PID {proc.pid} did not exit in time — sending SIGKILL.")
                proc.kill()
                proc.wait(timeout=3)
                print(f"[+] PID {proc.pid} killed.")
        except Exception as exc:
            print(f"[!] Error stopping PID {proc.pid}: {exc}")


def _signal_handler(signum: int, _frame) -> None:
    """Handle SIGINT / SIGTERM by cleaning up children, then re-raising."""
    sig_name = signal.Signals(signum).name
    print(f"\n[!] Received {sig_name} — shutting down …")
    _shutdown_children()
    sys.exit(0)


# ── Service launchers ────────────────────────────────────────────────────────

def ensure_redis() -> None:
    if is_redis_running():
        print("[+] Redis server is already running.")
        return

    print("[-] Redis server is not running. Attempting to start …")
    try:
        proc = subprocess.Popen(
            ["redis-server"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _child_processes.append(proc)
        time.sleep(2)
        if is_redis_running():
            print("[+] Redis server started successfully.")
        else:
            print("[!] Failed to start Redis. Run 'sudo service redis-server start' manually.")
    except FileNotFoundError:
        print("[!] 'redis-server' not found. Install with: sudo apt install redis-server")


def start_celery_worker(python_exe: str) -> None:
    print(f"[*] Starting Celery worker (using {python_exe}) …")
    try:
        project_root = Path(__file__).parent.absolute()
        logs_dir = project_root / "logs"
        logs_dir.mkdir(exist_ok=True, parents=True)
        log_fh = open(logs_dir / "celery_worker.log", "a")
        proc = subprocess.Popen(
            [python_exe, "-m", "celery", "-A", "app.celery_app",
             "worker", "--loglevel=info"],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        _child_processes.append(proc)
        print(f"[+] Celery worker launched (PID {proc.pid}). Logs → {logs_dir / 'celery_worker.log'}")
    except Exception as exc:
        print(f"[!] Could not start Celery worker: {exc}")


# ── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    from app.config import settings          # imported here so venv switch happens first

    python_exe = get_venv_python()
    project_root = Path(__file__).parent.absolute()

    # ── Auto-switch into venv if we aren't already there ─────────────
    if os.path.normpath(sys.executable) != os.path.normpath(python_exe):
        print(f"[*] Switching to virtual-env Python: {python_exe}")
        venv_dir = str(Path(python_exe).parent.parent)
        env = os.environ.copy()
        env["VIRTUAL_ENV"] = venv_dir
        env["PATH"] = str(Path(python_exe).parent) + os.pathsep + env.get("PATH", "")
        env["PYTHONPATH"] = str(project_root) + os.pathsep + env.get("PYTHONPATH", "")
        os.execve(python_exe, [python_exe] + sys.argv, env)

    # ── Register cleanup handlers ────────────────────────────────────
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    atexit.register(_shutdown_children)

    # ── Start background services ────────────────────────────────────
    print(f"--- {settings.APP_NAME} Startup Orchestrator ---")
    ensure_redis()
    start_celery_worker(python_exe)

    # ── Start FastAPI (blocks until server stops) ────────────────────
    print("[*] Starting FastAPI server on http://0.0.0.0:8000")
    try:
        import uvicorn
        uvicorn.run(
            "app.main:app",
            host="0.0.0.0",
            port=8000,
            reload=settings.DEBUG,
        )
    except ImportError:
        print("[!] Uvicorn not installed in this env — trying subprocess fallback …")
        subprocess.run(
            [python_exe, "-m", "uvicorn", "app.main:app",
             "--host", "0.0.0.0", "--port", "8000"],
        )
    finally:
        # Uvicorn exited (CTRL+C, crash, etc.) — clean up children
        _shutdown_children()


if __name__ == "__main__":
    main()
