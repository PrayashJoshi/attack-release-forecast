"""A stdin SMT-LIB front end for the cvc5 solver, built on the official `cvc5` PyPI package (1.4.2).

`cedar symcc` drives a solver process interactively: it writes SMT-LIB commands to stdin and reads one answer per
command. This script plays that process. It buffers stdin until the parentheses of a command balance (ignoring
string literals, |quoted| symbols and ; comments), hands the complete command to cvc5's own SMT-LIB parser, runs it
and prints cvc5's answer. Command-line arguments (`--lang smt`, `--tlimit=N`) are accepted; `--tlimit` is applied.
"""
import sys

import cvc5


def main() -> None:
    tm = cvc5.TermManager()
    solver = cvc5.Solver(tm)
    for a in sys.argv[1:]:
        if a.startswith("--tlimit="):
            solver.setOption("tlimit-per", a.split("=", 1)[1])
    sm = cvc5.SymbolManager(tm)
    parser = cvc5.InputParser(solver, sm)
    buf, depth, in_str, in_quote, started = [], 0, False, False, False
    while True:
        ch = sys.stdin.read(1)
        if ch == "":
            return
        if not started and ch.isspace():
            continue
        if not in_str and not in_quote and ch == ";":
            sys.stdin.readline()
            continue
        buf.append(ch)
        started = True
        if in_str:
            if ch == '"':
                in_str = False  # a doubled "" re-enters on the next character
            continue
        if in_quote:
            if ch == "|":
                in_quote = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "|":
            in_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if depth == 0:
            text = "".join(buf)
            buf, started = [], False
            parser.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6, text + "\n", "stdin")
            while True:
                cmd = parser.nextCommand()
                if cmd.isNull():
                    break
                out = cmd.invoke(solver, sm)
                if out:
                    sys.stdout.write(out if out.endswith("\n") else out + "\n")
                    sys.stdout.flush()
            if text.strip() == "(exit)":
                return


if __name__ == "__main__":
    main()
