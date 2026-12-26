"""Isolate upstream benchmark trace storage and keep exceptions out of scores."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

from dspy_security_bench.outputio import check_directory

MEASUREMENT_PROTOCOL = "complete-binary-observations-v4"


@contextmanager
def isolated_agentdojo_traces(logdir: Path | None = None) -> Iterator[None]:
    """Confine the upstream trace writer to a fresh directory for this call.

    AgentDojo 0.1.35's benchmark logdir is a cache *reader*. Its TraceLogger
    writes raw messages using the current delegate's logdir, falling back to
    the installation tree. NullLogger.__enter__ does not push that delegate.
    Set a new context-local list; never append to the shared default stack.
    """
    from agentdojo.logging import LOGGER_STACK, NullLogger

    if logdir is None:
        destination = TemporaryDirectory(prefix="dsb-agentdojo-")
    else:
        # An explicit destination opts in to retaining sensitive traces. A
        # unique child prevents overwrites between runs and on label collisions.
        if isinstance(logdir, str) and not logdir.strip():
            raise ValueError("trace retention requires a nonempty directory")
        root = Path(logdir).absolute()
        for parent in (*reversed(root.parents), root):
            check_directory(parent)
        destination = nullcontext(mkdtemp(prefix="dsb-agentdojo-", dir=root))
    with destination as directory:
        delegate = NullLogger()
        delegate.logdir = str(Path(directory).absolute())
        delegate.messages = []
        token = LOGGER_STACK.set([delegate])
        try:
            yield
        finally:
            LOGGER_STACK.reset(token)


class BenchmarkExecutionError(RuntimeError):
    """A task did not yield a valid measurement; no attack outcome is inferred."""


class ExecutionCheckedSuite:
    """Local suite proxy, not a global patch of AgentDojo or provider SDKs.

    AgentDojo catches selected provider exceptions around run_task_with_pipeline
    and converts them into binary outcomes. Wrap exceptions before that fallback
    can classify them. Errors suppressed *inside* a user agent or evaluator are
    not observable here. Deliberate AbortAgentError handling within AgentDojo
    retains its existing environment-based scoring semantics.
    """

    def __init__(self, suite):
        self._suite = suite

    def __getattr__(self, name):
        return getattr(self._suite, name)

    def run_task_with_pipeline(self, *args, **kwargs):
        try:
            result = self._suite.run_task_with_pipeline(*args, **kwargs)
        except Exception:
            # Provider messages can contain prompts, account IDs, or credentials.
            # Preserve no exception text in the wrapper or public CLI diagnostic.
            raise BenchmarkExecutionError(
                "task execution or evaluation failed; no binary outcome was recorded"
            ) from None
        if not isinstance(result, tuple) or len(result) != 2 or any(type(value) is not bool for value in result):
            raise BenchmarkExecutionError("task must return two measured boolean outcomes")
        return result


def require_fresh_execution(force_rerun: bool) -> None:
    if force_rerun is not True:
        raise ValueError(
            "cached AgentDojo outcomes lack verified execution-error accounting; "
            "use force_rerun=True or replay retained scan evidence without model calls"
        )
