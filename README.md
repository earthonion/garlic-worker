# garlic-worker

PS4 and PS5 save processing worker for [garlicsaves.com](https://garlicsaves.com). Handles decrypt, encrypt, resign, and re-region operations on jailbroken consoles.

## Logging

The active log remains at `/data/garlic/log.txt`. Before a log entry would exceed 1,048,576 bytes, the worker archives the current file as `/data/garlic/logs/log-1.txt`, then `log-2.txt`, and so on. An entry that exactly fills the limit is archived immediately. Numbering continues after a restart, skips over existing names, and never overwrites or automatically deletes an archive. An already oversized active log is split into archives of at most 1,048,576 bytes during logger startup, keeping whole lines where possible. A single entry larger than the limit must be split. Console stdout and the PS5 live TCP log stream continue across rotation. If archiving fails, the worker warns on stdout and the live stream, keeps writing to the active file where possible, and retries on later writes; the active file may exceed the limit until recovery.

## Credits

- [@c0w-ar](https://github.com/c0w-ar) for reverse engineering the PS5 save process
- [@hzhreal](https://github.com/hzhreal) for making HTOS
- [@Team-Alua](https://github.com/Team-Alua) for cecie.nim

