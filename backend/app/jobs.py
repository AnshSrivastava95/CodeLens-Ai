"""Single background train/evaluate job. Commands are fixed; requests only choose a key."""
import subprocess
import sys
import threading

from codelens_ml import config
from codelens_ml.inference import torch_python

from .db import EvaluationRun, TrainingRun, now, uid

COMMANDS = {
    ("baseline", "train"): ["codelens_ml.baseline"], ("baseline", "evaluate"): ["codelens_ml.baseline", "--evaluate-only"],
    ("cwe", "train"): ["codelens_ml.cwe"], ("cwe", "evaluate"): ["codelens_ml.cwe", "--evaluate-only"],
    ("transformer", "train"): ["codelens_ml.transformer", "train"], ("transformer", "evaluate"): ["codelens_ml.transformer", "evaluate"],
}


class Unavailable(Exception):
    pass


class Jobs:
    def __init__(self, session):
        self.session, self.lock, self.proc = session, threading.Lock(), None

    def start(self, target, kind):
        py = torch_python() if target == "transformer" else sys.executable
        if not py:
            raise Unavailable("The optional PyTorch environment is not installed. Run scripts/setup_transformer.ps1.")
        if kind == "train" and not (config.PROCESSED / "train.jsonl").exists():
            raise Unavailable("The processed dataset is missing. Run the download and preprocess commands first.")
        with self.lock:
            if self.proc is not None and self.proc.poll() is None:
                raise Unavailable("Another training or evaluation job is already running.")
            cls, run_id = (TrainingRun if kind == "train" else EvaluationRun), uid()
            logs = config.HOME / "logs"
            logs.mkdir(parents=True, exist_ok=True)
            log = open(logs / f"{run_id}.log", "wb")
            try:
                self.proc = subprocess.Popen([str(py), "-u", "-m", *COMMANDS[(target, kind)]], cwd=config.ML_ROOT,
                                             stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            except OSError:
                log.close()
                raise
            with self.session.begin() as s:
                s.add(cls(id=run_id, target=target, status="running", started_at=now()))
        threading.Thread(target=self._wait, args=(cls, run_id, self.proc, log), daemon=True).start()
        return run_id

    def _wait(self, cls, run_id, proc, log):
        code = proc.wait()
        log.close()
        with self.session.begin() as s:
            r = s.get(cls, run_id)
            r.status, r.exit_code, r.finished_at = ("completed" if code == 0 else "failed"), code, now()
