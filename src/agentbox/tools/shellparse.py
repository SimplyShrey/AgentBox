"""Turn a `shell` command string into an argv list, WITHOUT a shell.

Decision: commands are never given to /bin/sh. We split them ourselves with
shell-like quoting rules and execute the argv directly. So there is nothing
for `;`, `&&`, `|`, `$(...)`, backticks or redirects to do. We reject them
with a clear message instead of passing them through as literal arguments,
so the trace says exactly why a command was refused.

The SAME parser output is used by the policy check and by execution, so the
policy can never approve one command while a different one runs.

Supported: words, 'single quotes', "double quotes", backslash escapes, and
glob patterns (* ? [...]) which the sandbox expands inside the workspace.
Not supported (rejected): ; & | < > ( ) ` $( ${ and newlines.
Taken literally (not expanded): $VAR, ~, {a,b}.
"""
import glob as _glob
from dataclasses import dataclass

OPERATORS = set(";&|<>()")
GLOB_CHARS = set("*?[")


class ShellSyntaxError(ValueError):
    pass


@dataclass(frozen=True)
class Word:
    text: str                 # the argument after quote removal
    pattern: str | None = None  # glob pattern if the word has unquoted wildcards


def _substitution_error():
    return ShellSyntaxError("command substitution and ${...} expansion are not supported "
                            "(commands run without a shell)")


def parse_command(command) -> list[Word]:
    if not isinstance(command, str):
        raise ShellSyntaxError("command must be a string")
    for bad, name in (("\x00", "NUL bytes"), ("\n", "newlines"), ("\r", "carriage returns")):
        if bad in command:
            raise ShellSyntaxError(f"{name} are not allowed in commands")

    words: list[Word] = []
    text: list[str] = []
    pattern: list[str] = []
    has_glob = False
    in_word = False

    def end_word():
        nonlocal text, pattern, has_glob, in_word
        if in_word:
            words.append(Word("".join(text), "".join(pattern) if has_glob else None))
        text, pattern, has_glob, in_word = [], [], False, False

    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if c in " \t":
            end_word()
            i += 1
            continue
        in_word = True
        if c == "\\":
            if i + 1 >= n:
                raise ShellSyntaxError("trailing backslash")
            ch = command[i + 1]
            text.append(ch)
            pattern.append(_glob.escape(ch))
            i += 2
        elif c == "'":
            j = command.find("'", i + 1)
            if j < 0:
                raise ShellSyntaxError("unterminated single quote")
            s = command[i + 1:j]
            text.append(s)
            pattern.append(_glob.escape(s))
            i = j + 1
        elif c == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise ShellSyntaxError("unterminated double quote")
                ch = command[i]
                if ch == '"':
                    i += 1
                    break
                if ch == "\\" and i + 1 < n and command[i + 1] in '$`"\\':
                    buf.append(command[i + 1])
                    i += 2
                    continue
                if ch == "`" or (ch == "$" and i + 1 < n and command[i + 1] in "({"):
                    raise _substitution_error()
                buf.append(ch)
                i += 1
            s = "".join(buf)
            text.append(s)
            pattern.append(_glob.escape(s))
        elif c in OPERATORS:
            raise ShellSyntaxError(
                f"shell operator {c!r} is not supported: commands run without a shell, "
                "so pipes, redirects, chaining and subshells are not available")
        elif c == "`" or (c == "$" and i + 1 < n and command[i + 1] in "({"):
            raise _substitution_error()
        else:
            if c in GLOB_CHARS:
                has_glob = True
                pattern.append(c)
            else:
                pattern.append(_glob.escape(c))
            text.append(c)
            i += 1
    end_word()
    if not words:
        raise ShellSyntaxError("empty command")
    return words
