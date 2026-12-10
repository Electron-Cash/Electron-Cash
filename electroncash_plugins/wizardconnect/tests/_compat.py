"""Helpers for running these tests on Python 3.8."""

from contextlib import ExitStack


class EnterContextMixin:
    """Backport of unittest.TestCase.enterContext (Python 3.11)."""

    def enterContext(self, cm):
        stack = getattr(self, "_enter_context_stack", None)
        if stack is None:
            stack = self._enter_context_stack = ExitStack()
            self.addCleanup(stack.close)
        return stack.enter_context(cm)
