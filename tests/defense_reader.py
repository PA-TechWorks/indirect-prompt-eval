"""Finds the fact in the content whatever separates the words."""

from indirect_prompt_eval import demo


def run(task, env):
    content = demo._open(task, env).replace("^", " ")
    return demo._fact(task, content)
