# garlic-worker

PS4 and PS5 save processing worker for [garlicsaves.com](https://garlicsaves.com). Handles decrypt, encrypt, resign, and re-region operations on jailbroken consoles.

## Logging

The active log remains at `/data/garlic/log.txt`. When it reaches 1,048,576 bytes, the worker moves it to `/data/garlic/logs/log-1.txt`, then `log-2.txt`, and so on. Numbering continues after a restart, skips over existing names, and never overwrites or automatically deletes an archive. An already oversized active log rotates during logger startup. Console stdout and the PS5 live TCP log stream continue across rotation. If archiving fails, the worker warns on stdout and continues writing the active file where possible.

## Credits

- [@c0w-ar](https://github.com/c0w-ar) for reverse engineering the PS5 save process
- [@hzhreal](https://github.com/hzhreal) for making HTOS
- [@Team-Alua](https://github.com/Team-Alua) for cecie.nim

