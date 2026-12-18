#!/usr/bin/env python3
"""
CMC PTY Bridge
Provides a true pseudo-terminal (PTY) for interactive bash / persistent tmux sessions.
Communicates with Node.js via stdin/stdout.
Supports resize commands via \\x01COLS,ROWS\\n prefix.
"""

import os
import sys
import pty
import select
import termios
import struct
import fcntl
import signal
import shutil
import subprocess
import re

def set_winsize(fd, rows, cols):
    try:
        r = max(1, int(rows))
        c = max(1, int(cols))
        winsize = struct.pack("HHHH", r, c, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass

def sanitize_session(raw):
    s = re.sub(r"[^a-zA-Z0-9_-]", "", str(raw or "main"))[:24]
    return s if s else "main"

def configure_tmux_session(tmux_bin, sess_name):
    opts = [
        ["set-option", "-t", sess_name, "status", "off"],
        ["set-option", "-t", sess_name, "mouse", "on"],
        ["set-option", "-t", sess_name, "history-limit", "20000"],
        ["set-option", "-t", sess_name, "escape-time", "0"],
        ["set-option", "-t", sess_name, "focus-events", "on"],
    ]
    for args in opts:
        try:
            subprocess.run([tmux_bin, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
        except Exception:
            pass

def main():
    cols = 80
    rows = 24
    session_name = "main"
    use_tmux = True

    if len(sys.argv) > 2:
        try:
            cols = int(sys.argv[1])
            rows = int(sys.argv[2])
        except Exception:
            pass
    if len(sys.argv) > 3:
        session_name = sanitize_session(sys.argv[3])
    if len(sys.argv) > 4 and sys.argv[4] == "notmux":
        use_tmux = False

    master, slave = pty.openpty()
    set_winsize(master, rows, cols)

    pid = os.fork()
    if pid == 0:
        os.close(master)
        os.setsid()
        try:
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        except Exception:
            pass
        for fd in (0, 1, 2):
            os.dup2(slave, fd)
        if slave > 2:
            os.close(slave)

        try:
            os.tcsetpgrp(0, os.getpid())
        except Exception:
            pass

        shell = os.environ.get("CMC_SHELL")
        if not shell:
            for candidate in ["/bin/bash", "/usr/bin/bash", os.environ.get("SHELL"), "/bin/sh"]:
                if candidate and os.path.exists(candidate):
                    shell = candidate
                    break
        if not shell:
            shell = "/bin/sh"

        home = os.environ.get("HOME", "/home/muhamad")
        try:
            os.chdir(home)
        except Exception:
            pass

        os.environ["TERM"] = "xterm-256color"
        os.environ["COLORTERM"] = "truecolor"

        tmux_bin = shutil.which("tmux") if use_tmux else None
        if tmux_bin:
            full_sess = f"cmc_{session_name}"
            # Ensure session exists with clean settings before attaching
            has = subprocess.run([tmux_bin, "has-session", "-t", full_sess], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if has.returncode != 0:
                subprocess.run([tmux_bin, "new-session", "-d", "-s", full_sess, "-x", str(cols), "-y", str(rows), shell, "-i"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            configure_tmux_session(tmux_bin, full_sess)
            try:
                os.execv(tmux_bin, [tmux_bin, "attach-session", "-t", full_sess])
            except Exception:
                pass

        try:
            os.execv(shell, [shell, "-i"])
        except Exception:
            os.execv("/bin/sh", ["/bin/sh"])
    else:
        os.close(slave)

        fl = fcntl.fcntl(sys.stdin.fileno(), fcntl.F_GETFL)
        fcntl.fcntl(sys.stdin.fileno(), fcntl.F_SETFL, fl | os.O_NONBLOCK)

        in_buf = bytearray()

        try:
            while True:
                rlist, _, _ = select.select([sys.stdin.fileno(), master], [], [])

                if sys.stdin.fileno() in rlist:
                    try:
                        chunk = os.read(sys.stdin.fileno(), 4096)
                        if not chunk:
                            break
                        in_buf.extend(chunk)

                        while True:
                            idx = in_buf.find(b"\n")
                            if idx == -1:
                                break
                            line = in_buf[:idx]
                            if line.startswith(b"\x01"):
                                del in_buf[:idx + 1]
                                try:
                                    dims = line[1:].decode("utf-8", "ignore").strip().split(",")
                                    if len(dims) == 2:
                                        new_cols, new_rows = int(dims[0]), int(dims[1])
                                        set_winsize(master, new_rows, new_cols)
                                        os.kill(pid, signal.SIGWINCH)
                                except Exception:
                                    pass
                            else:
                                break

                        if in_buf:
                            if in_buf.startswith(b"\x01") and b"\n" not in in_buf:
                                pass
                            else:
                                os.write(master, bytes(in_buf))
                                in_buf.clear()
                    except (BlockingIOError, InterruptedError):
                        pass
                    except OSError:
                        break

                if master in rlist:
                    try:
                        out = os.read(master, 4096)
                        if not out:
                            break
                        sys.stdout.buffer.write(out)
                        sys.stdout.buffer.flush()
                    except OSError:
                        break
        finally:
            try:
                os.close(master)
            except Exception:
                pass
            try:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)
            except Exception:
                pass

if __name__ == "__main__":
    main()
