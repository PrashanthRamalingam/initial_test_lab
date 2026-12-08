"""Follow a log file that another program appends to."""

import os
import time


def follow(path, on_line, limit, pause=1.0, stop=None):
    """Call on_line(text) for each complete line added to `path`, forever.

    Lines written before the call are not replayed.  Once everything has
    been read and the file has grown past `limit` bytes it is emptied; the
    writers append, so that is safe and keeps the file small.
    """
    try:
        offset = os.path.getsize(path)
    except OSError:
        offset = 0
    while not (stop and stop()):
        time.sleep(pause)
        try:
            size = os.path.getsize(path)
            if size < offset:  # replaced or emptied by someone else
                offset = 0
            if size == offset:
                continue
            with open(path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read()
            # Only whole lines; a half-written one is read next time round.
            chunk = chunk[:chunk.rfind(b"\n") + 1]
            offset += len(chunk)
            for line in chunk.decode("utf-8", "replace").splitlines():
                try:
                    on_line(line)
                except Exception:
                    pass  # one bad line must not stop the reader
            if offset >= limit and os.path.getsize(path) == offset:
                os.truncate(path, 0)
                offset = 0
        except OSError:
            continue
